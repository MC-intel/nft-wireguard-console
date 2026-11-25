"""WireGuard support: conf model, live status parsing, and host-side install/read helpers.

Design rules (same spirit as the nft side):
- The private key never reaches this app. Configs are read with the key masked as @PRIVATE_KEY@ and
  written back through a host-side script that substitutes the key already on the host (or creates one).
- Every user-supplied field is validated and the conf re-rendered from fields, never pasted through.
- wg0 carries no management traffic (ssh uses the LAN / tailnet), so a bad tunnel config cannot lock
  anyone out; the install script still restores the previous conf if the interface fails to come up.
"""
import ipaddress
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import sshrun

IFACE = "wg0"
CONF = "/etc/wireguard/wg0.conf"
PLACEHOLDER = "@PRIVATE_KEY@"
LOCAL = "local"            # pseudo ssh alias: run on this machine with sudo
HANDSHAKE_OK_SECONDS = 300

_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class WgError(Exception):
    pass


@dataclass
class Peer:
    name: str
    pubkey: str
    allowed: str                 # comma separated CIDRs
    endpoint: str = ""           # host:port, optional
    keepalive: int = 0           # seconds, 0 = off
    extra: List[str] = field(default_factory=list)


@dataclass
class Interface:
    address: str                 # CIDR, e.g. 10.99.0.2/24
    port: int = 51820
    extra: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- validation
def validate_key(k: str) -> str:
    k = k.strip()
    if not _KEY.match(k):
        raise ValueError("Public key must be 44 characters of base64 ending in '='")
    return k


def validate_peer(p: Peer) -> Peer:
    name = p.name.strip()
    if not _NAME.match(name):
        raise ValueError("Name may contain letters, digits, _ . - (max 32 characters)")
    key = validate_key(p.pubkey)
    nets = []
    for part in p.allowed.replace(" ", "").split(","):
        if not part:
            continue
        try:
            n = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ValueError(f"'{part}' is not an IP network (use 10.99.0.2/32)") from None
        if n.prefixlen < (8 if n.version == 4 else 16):
            raise ValueError(f"{n} is too broad: wg-quick would route it and could cut off SSH. "
                             "Use a narrower network")
        nets.append(str(n))
    if not nets:
        raise ValueError("Allowed IPs is required")
    if len(nets) > 16:
        raise ValueError("At most 16 allowed networks")
    ep = p.endpoint.strip()
    if ep:
        host, sep, port = ep.rpartition(":")
        host = host.strip("[]")
        if not sep or not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError("Endpoint must look like 192.168.1.17:51820")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not _HOST.match(host):
                raise ValueError("Endpoint host must be an IP address or hostname") from None
        ep = (f"[{host}]" if ":" in host else host) + ":" + port
    ka = int(p.keepalive or 0)
    if not 0 <= ka <= 600:
        raise ValueError("Keepalive must be 0-600 seconds")
    return Peer(name, key, ",".join(nets), ep, ka, [x for x in p.extra if _safe_extra(x)])


def validate_interface(i: Interface) -> Interface:
    try:
        addr = ipaddress.ip_interface(i.address.strip())
    except ValueError:
        raise ValueError("Address must be an IP with prefix, e.g. 10.99.0.2/24") from None
    port = int(i.port)
    if not 1 <= port <= 65535:
        raise ValueError("Listen port out of range")
    return Interface(str(addr), port, [x for x in i.extra if _safe_extra(x)])


def _safe_extra(line: str) -> bool:
    """Lines we preserve verbatim: must be plain `Key = value` without secrets or shell hooks."""
    m = re.match(r"^([A-Za-z]+)\s*=\s*([^\n\r]*)$", line.strip())
    if not m:
        return False
    return m.group(1).lower() in ("mtu", "dns", "fwmark", "table", "saveconfig") and \
        not re.search(r"[;&|`$<>\\]", m.group(2))


# --------------------------------------------------------------------------- conf text
def render_conf(iface: Interface, peers: List[Peer]) -> str:
    iface = validate_interface(iface)
    out = ["# Managed by fw-console. Edit via the app; the private key stays on this host.",
           "[Interface]", f"Address = {iface.address}", f"ListenPort = {iface.port}",
           f"PrivateKey = {PLACEHOLDER}"]
    out += list(iface.extra)
    for p in peers:
        p = validate_peer(p)
        out += ["", f"# fwc-peer: {p.name}", "[Peer]", f"PublicKey = {p.pubkey}",
                f"AllowedIPs = {p.allowed}"]
        if p.endpoint:
            out.append(f"Endpoint = {p.endpoint}")
        if p.keepalive:
            out.append(f"PersistentKeepalive = {p.keepalive}")
        out += list(p.extra)
    return "\n".join(out) + "\n"


def parse_conf(text: str) -> Tuple[Interface, List[Peer]]:
    """Parse a (masked) wg conf. Raises ValueError for things the app can't safely round-trip."""
    iface = Interface("", 51820)
    peers: List[Peer] = []
    section, cur, pending_name = None, None, ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = re.match(r"#\s*fwc-peer:\s*(.+)$", line)
            if m:
                pending_name = m.group(1).strip()
            continue
        low = line.lower()
        if low == "[interface]":
            section = "i"
            continue
        if low == "[peer]":
            section = "p"
            cur = Peer(pending_name or f"peer{len(peers) + 1}", "", "")
            peers.append(cur)
            pending_name = ""
            continue
        k, sep, v = line.partition("=")
        if not sep:
            raise ValueError(f"Unrecognised line: {line[:40]}")
        k, v = k.strip(), v.strip()
        kl = k.lower()
        if kl == "presharedkey":
            raise ValueError("This config uses a PresharedKey, which fw-console does not manage")
        if kl in ("postup", "postdown", "preup", "predown"):
            raise ValueError(f"This config has a {k} hook, which fw-console will not rewrite")
        if section == "i":
            if kl == "address":
                iface.address = v.replace(" ", "")
            elif kl == "listenport":
                iface.port = int(v)
            elif kl == "privatekey":
                pass
            else:
                iface.extra.append(f"{k} = {v}")
        elif section == "p" and cur is not None:
            if kl == "publickey":
                cur.pubkey = v
            elif kl == "allowedips":
                cur.allowed = v.replace(" ", "")
            elif kl == "endpoint":
                cur.endpoint = v
            elif kl == "persistentkeepalive":
                cur.keepalive = int(v)
            else:
                cur.extra.append(f"{k} = {v}")
        else:
            raise ValueError(f"Line outside a section: {line[:40]}")
    if not iface.address:
        raise ValueError("No [Interface] Address found")
    return iface, peers


# --------------------------------------------------------------------------- live status
@dataclass
class LivePeer:
    pubkey: str
    endpoint: str
    allowed: str
    handshake: int      # epoch seconds, 0 = never
    rx: int
    tx: int
    keepalive: str


@dataclass
class WgStatus:
    installed: bool = False
    service: str = ""        # systemctl is-active wg-quick@wg0
    enabled: str = ""        # systemctl is-enabled wg-quick@wg0
    up: bool = False
    pubkey: str = ""
    port: int = 0
    address: str = ""
    peers: List[LivePeer] = field(default_factory=list)

    def fresh_peers(self, now: Optional[float] = None) -> int:
        now = time.time() if now is None else now
        return sum(1 for p in self.peers if p.handshake and now - p.handshake < HANDSHAKE_OK_SECONDS)


def status_command() -> str:
    """Shell fragment for the monitor poll; the private key is blanked on the host before it leaves."""
    return (
        f"echo '##wgsvc'; systemctl is-active wg-quick@{IFACE} 2>&1; systemctl is-enabled wg-quick@{IFACE} 2>&1; "
        f"echo '##wgdump'; if command -v wg >/dev/null 2>&1; then echo installed; "
        f"sudo -n wg show {IFACE} dump 2>&1 | awk 'BEGIN{{FS=OFS=\"\\t\"}} NF==4{{$1=\"x\"}} {{print}}'; "
        f"else echo missing; fi; "
        f"echo '##wgaddr'; ip -br -4 addr show dev {IFACE} 2>&1"
    )


def parse_status(svc: str, dump: str, addr: str) -> WgStatus:
    st = WgStatus()
    sl = [x.strip() for x in svc.splitlines() if x.strip()]
    st.service = sl[0] if sl else ""
    st.enabled = sl[1] if len(sl) > 1 else ""
    lines = dump.splitlines()
    st.installed = bool(lines) and lines[0].strip() == "installed"
    for line in lines[1:]:
        f = line.split("\t")
        if len(f) == 4:                       # interface: private-key(blanked) public-key listen-port fwmark
            st.up, st.pubkey = True, f[1]
            st.port = int(f[2]) if f[2].isdigit() else 0
        elif len(f) == 8:                     # peer: pub psk endpoint allowed handshake rx tx keepalive
            ep = f[2] if f[2] != "(none)" else ""
            st.peers.append(LivePeer(f[0], ep, f[3], int(f[4] or 0), int(f[5] or 0), int(f[6] or 0),
                                     f[7] if f[7] != "off" else ""))
    ap = addr.split()
    if len(ap) >= 3 and not addr.startswith("Device"):
        st.address = ap[2]
    return st


def human_age(handshake: int, now: Optional[float] = None) -> str:
    if not handshake:
        return "never"
    s = max(0, int((time.time() if now is None else now) - handshake))
    if s < 90:
        return f"{s}s ago"
    if s < 5400:
        return f"{s // 60}m ago"
    return f"{s // 3600}h ago"


# --------------------------------------------------------------------------- running on hosts
def _run(alias: str, command: str, stdin: Optional[str] = None, timeout: int = 40):
    if alias == LOCAL:
        try:
            p = subprocess.run(["bash", "-c", command], input=stdin, capture_output=True, text=True,
                               timeout=timeout)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 255, "", f"timed out after {timeout}s"
    return sshrun.run(alias, command, stdin=stdin, timeout=timeout)


def _sh(alias: str, script: str, timeout: int = 60) -> str:
    rc, out, err = _run(alias, "sudo -n sh -s", stdin=script, timeout=timeout)
    if rc != 0:
        raise WgError((err or out).strip() or f"remote command failed (exit {rc})")
    return out


_GETKEY = r"""
getkey() {
  k=$(sed -n 's/^PrivateKey[[:space:]]*=[[:space:]]*//p' /etc/wireguard/wg0.conf 2>/dev/null | head -1)
  if [ -n "$k" ] && [ "$k" != "@PRIVATE_KEY@" ]; then echo "$k"; return; fi
  [ -s /etc/wireguard/wg0.key ] || wg genkey > /etc/wireguard/wg0.key
  cat /etc/wireguard/wg0.key
}
"""


def install_tools(alias: str) -> None:
    _sh(alias, "command -v wg >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard-tools </dev/null\n",
        timeout=300)


def public_key(alias: str) -> str:
    """Ensure the host has a WireGuard key (created on the host if needed) and return the public half."""
    out = _sh(alias, "set -eu\numask 077\ninstall -d -m 700 /etc/wireguard\n" + _GETKEY +
              "getkey | wg pubkey\n")
    return validate_key(out.strip().splitlines()[-1])


def read_conf(alias: str) -> Optional[str]:
    """Masked conf text, or None if the host has no wg0.conf."""
    rc, out, err = _run(alias, f"sudo -n test -f {CONF} || exit 3; "
                               f"sudo -n sed 's/^PrivateKey.*/PrivateKey = {PLACEHOLDER}/' {CONF}")
    if rc == 3:
        return None
    if rc != 0:
        raise WgError(err.strip() or f"could not read {CONF}")
    return out


def install_conf(alias: str, text: str) -> None:
    """Write a rendered conf (with the placeholder) to the host and (re)start wg-quick@wg0."""
    if text.count(PLACEHOLDER) != 1 or "FWC_EOF" in text:
        raise WgError("Refusing to install an unexpected config")
    script = (
        "set -eu\numask 077\nD=/etc/wireguard\nC=$D/wg0.conf\ninstall -d -m 700 $D\n"
        "T=$(mktemp -d)\ntrap 'rm -rf \"$T\"' EXIT\n" + _GETKEY +
        "cat > $T/in.conf <<'FWC_EOF'\n" + text + "FWC_EOF\n"
        "key=$(getkey)\n"
        "awk -v k=\"$key\" '{sub(/@PRIVATE_KEY@/,k)}1' $T/in.conf > $T/new.conf\n"
        "wg-quick strip $T/new.conf >/dev/null </dev/null\n"
        "if [ -f $C ]; then cp -p $C $C.bak-$(date +%Y%m%d-%H%M%S); fi\n"
        "ls -1t $C.bak-* 2>/dev/null | tail -n +11 | xargs -r rm --\n"
        "install -m 600 $T/new.conf $C\n"
        "systemctl enable wg-quick@wg0 >/dev/null 2>&1 </dev/null || true\n"
        "if ! systemctl restart wg-quick@wg0 </dev/null; then\n"
        "  b=$(ls -1t $C.bak-* 2>/dev/null | head -1)\n"
        "  if [ -n \"$b\" ]; then install -m 600 \"$b\" $C; systemctl restart wg-quick@wg0 </dev/null || true; fi\n"
        "  echo 'wg0 failed to start; previous config restored' >&2; exit 1\n"
        "fi\n"
    )
    _sh(alias, script, timeout=90)


def restart(alias: str) -> None:
    _sh(alias, f"systemctl restart wg-quick@{IFACE} </dev/null\n")


# --------------------------------------------------------------------------- firewall rules
def fw_rules(port: int, lan: str):
    from .rules import Rule
    return [Rule(proto="udp", port=str(port), src=lan, action="accept", comment="WireGuard mesh from LAN"),
            Rule(iface=IFACE, proto="any", action="accept", comment="WireGuard tunnel peers")]


def ensure_fw_rules(text: str, port: int, lan: str) -> Tuple[str, int]:
    """Add the WireGuard managed rules to a ruleset text if missing. Returns (new_text, rules_added)."""
    from . import rules
    have = rules.parse_block(text)
    key = lambda r: (r.iface, r.proto, r.port, r.src, r.action)  # noqa: E731
    present = {key(r) for r in have}
    add = [r for r in map(rules.validate, fw_rules(port, lan)) if key(r) not in present]
    if not add:
        return text, 0
    return rules.replace_block(text, have + add), len(add)
