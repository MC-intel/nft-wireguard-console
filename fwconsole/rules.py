"""Managed-rule model: the rules the app edits live between BEGIN/END markers in the host's nft file.

Each rule is stored as a `# fwc:{json}` comment followed (if enabled) by the generated nft line.
Everything user-supplied is validated and re-rendered from fields, never pasted through, because the
resulting file is loaded by root.
"""
import ipaddress
import json
import re
from dataclasses import asdict, dataclass

BEGIN = "# BEGIN fwconsole-managed"
END = "# END fwconsole-managed"
INDENT = "\t\t"
PROTOS = ("tcp", "udp", "icmp", "any")
ACTIONS = ("accept", "drop", "reject")

_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_PORT = re.compile(r"^\d{1,5}(-\d{1,5})?$")
_BAD_COMMENT = re.compile(r"[^\w .,:/()+@-]")


@dataclass
class Rule:
    iface: str = ""
    proto: str = "tcp"
    port: str = ""
    src: str = ""
    action: str = "accept"
    comment: str = ""
    enabled: bool = True

    def describe(self) -> str:
        what = "any traffic" if self.proto == "any" else (
            self.proto.upper() + (f" port {self.port}" if self.port else ""))
        who = f" from {self.src}" if self.src else ""
        where = f" on {self.iface}" if self.iface else ""
        return f"{self.action.capitalize()} {what}{who}{where}"


def validate(r: Rule) -> Rule:
    """Return a cleaned copy or raise ValueError with a user-readable message."""
    iface = r.iface.strip()
    if iface and not _IFACE.match(iface):
        raise ValueError("Interface may only contain letters, digits, _ . - (max 15 characters)")
    proto = r.proto.strip().lower()
    if proto not in PROTOS:
        raise ValueError("Protocol must be tcp, udp, icmp or any")
    action = r.action.strip().lower()
    if action not in ACTIONS:
        raise ValueError("Action must be accept, drop or reject")

    port = r.port.replace(" ", "")
    if port:
        if proto not in ("tcp", "udp"):
            raise ValueError("Ports only apply to tcp or udp")
        parts = port.split(",")
        if len(parts) > 16:
            raise ValueError("At most 16 ports")
        for p in parts:
            if not _PORT.match(p):
                raise ValueError(f"Bad port '{p}' (use 22, 8000-8100 or 80,443)")
            lo, _, hi = p.partition("-")
            lo_i, hi_i = int(lo), int(hi or lo)
            if not (1 <= lo_i <= 65535 and 1 <= hi_i <= 65535 and lo_i <= hi_i):
                raise ValueError(f"Port out of range: {p}")

    src = r.src.strip()
    if src:
        try:
            src = str(ipaddress.ip_network(src, strict=False))
        except ValueError:
            raise ValueError(f"'{src}' is not an IP address or CIDR network") from None

    if proto == "any" and not (iface or src or action == "drop"):
        raise ValueError("An accept-everything rule needs an interface or a source")

    comment = _BAD_COMMENT.sub("", r.comment.strip())[:60]
    return Rule(iface, proto, port, src, action, comment, bool(r.enabled))


def to_nft(r: Rule) -> str:
    r = validate(r)
    t = []
    if r.iface:
        t.append(f'iifname "{r.iface}"')
    if r.src:
        t.append(("ip6" if ":" in r.src else "ip") + f" saddr {r.src}")
    if r.proto in ("tcp", "udp"):
        if r.port:
            ports = r.port.split(",")
            body = ports[0] if len(ports) == 1 else "{ " + ", ".join(ports) + " }"
            t.append(f"{r.proto} dport {body}")
        else:
            t.append(f"meta l4proto {r.proto}")
    elif r.proto == "icmp":
        t.append("meta l4proto { icmp, ipv6-icmp }")
    t.append("counter")
    t.append(r.action)
    if r.comment:
        t.append(f'comment "{r.comment}"')
    return " ".join(t)


def render_block(rules) -> str:
    lines = [INDENT + BEGIN + " (edited by fw-console; hand edits between the markers are overwritten)"]
    for r in rules:
        c = validate(r)
        lines.append(INDENT + "# fwc:" + json.dumps(asdict(c), separators=(",", ":")))
        if c.enabled:
            lines.append(INDENT + to_nft(c))
    lines.append(INDENT + END)
    return "\n".join(lines)


def has_block(text: str) -> bool:
    return BEGIN in text and END in text and text.index(BEGIN) < text.index(END)


def parse_block(text: str):
    if not has_block(text):
        return []
    inner = text[text.index(BEGIN):text.index(END)]
    out = []
    for line in inner.splitlines():
        s = line.strip()
        if s.startswith("# fwc:"):
            try:
                out.append(Rule(**json.loads(s[len("# fwc:"):])))
            except (ValueError, TypeError):
                continue
    return out


def replace_block(text: str, rules) -> str:
    if not has_block(text):
        raise ValueError("Ruleset has no fw-console markers (see README, 'Adopting a host')")
    start = text.rindex("\n", 0, text.index(BEGIN)) + 1
    end_idx = text.index(END)
    end = text.find("\n", end_idx)
    end = len(text) if end == -1 else end
    return text[:start] + render_block(rules) + text[end:]
