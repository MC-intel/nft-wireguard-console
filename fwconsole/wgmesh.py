"""Full-mesh WireGuard between the configured nodes (tunnel subnet, UDP port and LAN endpoints from the config).

Usage: python3 -m fwconsole.wgmesh plan|up|status
`up` is idempotent: ensure tools + keys, open the firewalls, then write every node's wg0.conf.
Private keys are generated on, and never leave, each node.
"""
import sys
from dataclasses import dataclass
from typing import Dict, List

from . import apply as fwapply
from . import monitor, wg
from . import hosts
from .hosts import BY_KEY

_MESH = hosts.load_mesh(hosts._CFG)
LAN = _MESH.get("lan", "192.168.1.0/24")
PORT = int(_MESH.get("port", 51820))


@dataclass(frozen=True)
class Node:
    name: str
    alias: str      # ssh alias, or wg.LOCAL for this machine
    tunnel_ip: str
    lan_ip: str
    pubkey: str = ""   # set for external peers: the device keeps its own key and config

    @property
    def external(self) -> bool:
        """External peers (e.g. a phone) are listed on the managed nodes but never configured by us."""
        return bool(self.pubkey)


# Roaming external peers (phone) get no endpoint written for them: they dial in and keep the tunnel alive.
NODES: List[Node] = [Node(n["name"], wg.LOCAL if n.get("local") else n.get("ssh", n["name"]), n["tunnel_ip"],
                          n.get("lan_ip", ""), n.get("pubkey", "")) for n in _MESH.get("node", [])]
MANAGED: List[Node] = [n for n in NODES if not n.external]


def peers_for(me: Node, keys: Dict[str, str]) -> List[wg.Peer]:
    return [wg.Peer(n.name, keys[n.name], f"{n.tunnel_ip}/32",
                    "" if n.external else f"{n.lan_ip}:{PORT}", 25)
            for n in NODES if n.name != me.name]


def conf_for(me: Node, keys: Dict[str, str]) -> str:
    return wg.render_conf(wg.Interface(f"{me.tunnel_ip}/24", PORT), peers_for(me, keys))


def collect_keys(log=print) -> Dict[str, str]:
    keys = {n.name: n.pubkey for n in NODES if n.external}
    for n in MANAGED:
        wg.install_tools(n.alias)
        keys[n.name] = wg.public_key(n.alias)
        log(f"{n.name}: public key {keys[n.name]}")
    return keys


def open_firewalls(log=print) -> None:
    for n in MANAGED:
        if n.alias == wg.LOCAL:
            wg._sh(wg.LOCAL,
                   f"ufw allow from {LAN} to any port {PORT} proto udp comment 'WireGuard mesh' >/dev/null\n"
                   "ufw allow in on wg0 comment 'WireGuard tunnel' >/dev/null\n")
            log(f"{n.name}: ufw allows WireGuard from the LAN and on wg0")
            continue
        h = BY_KEY[n.alias]
        text = monitor.read_rules_file(h)
        new, added = wg.ensure_fw_rules(text, PORT, LAN)
        if not added:
            log(f"{n.name}: firewall already allows WireGuard")
            continue
        ok = fwapply.apply_unattended(h, new)
        log(f"{n.name}: firewall rules {'applied' if ok else 'FAILED verification, rolled back'}")
        if not ok:
            raise wg.WgError(f"firewall change on {n.name} failed verification")


def up(log=print) -> None:
    keys = collect_keys(log)
    open_firewalls(log)
    for n in MANAGED:
        wg.install_conf(n.alias, conf_for(n, keys))
        log(f"{n.name}: wg0 {n.tunnel_ip} configured and started")


def status() -> None:
    for n in MANAGED:
        _, out, _ = wg._run(n.alias, wg.status_command())
        s = {}
        cur = None
        for line in out.splitlines():
            if line.startswith("##wg"):
                cur = line[2:]
                s[cur] = []
            elif cur:
                s[cur].append(line)
        st = wg.parse_status("\n".join(s.get("wgsvc", [])), "\n".join(s.get("wgdump", [])),
                             "\n".join(s.get("wgaddr", [])))
        print(f"{n.name:8} {n.tunnel_ip:10} up={st.up} peers_fresh={st.fresh_peers()}/{len(st.peers)}")
        for p in st.peers:
            print(f"    {p.pubkey[:8]}… {p.endpoint:22} handshake {wg.human_age(p.handshake)} rx {p.rx} tx {p.tx}")


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else ""
    try:
        if cmd == "plan":
            for n in NODES:
                where = "external (own key/config, roams)" if n.external else \
                    f"endpoint {n.lan_ip}:{PORT}  via {n.alias}"
                print(f"{n.name:8} {n.tunnel_ip}/24  {where}")
        elif cmd == "up":
            up()
        elif cmd == "status":
            status()
        else:
            print("usage: python3 -m fwconsole.wgmesh plan|up|status", file=sys.stderr)
            return 2
    except (wg.WgError, fwapply.ApplyError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
