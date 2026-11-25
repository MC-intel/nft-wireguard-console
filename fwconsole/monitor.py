"""One ssh round trip per host per refresh."""
from dataclasses import dataclass, field
from typing import List, Optional

from . import parse, sshrun, wg
from .hosts import Host


@dataclass
class Snapshot:
    ok: bool = False
    error: str = ""
    service: str = ""
    rollback_pending: bool = False
    table_loaded: bool = False
    chains: List[parse.Chain] = field(default_factory=list)
    listeners: List[parse.Listener] = field(default_factory=list)
    drops: List[parse.Drop] = field(default_factory=list)
    established: int = 0
    load: str = ""
    uptime: str = ""
    wgs: wg.WgStatus = field(default_factory=wg.WgStatus)


def _cmd(h: Host) -> str:
    return (
        f"echo '##svc'; systemctl is-active {h.service} 2>&1; "
        f"echo '##timer'; systemctl is-active fwc-rollback.timer 2>&1; "
        f"echo '##nft'; sudo -n nft -a list table inet {h.table} 2>&1; "
        f"echo '##ss'; sudo -n ss -H -tulnp 2>&1; "
        f"echo '##est'; sudo -n ss -H -tn state established 2>&1 | wc -l; "
        f"echo '##log'; sudo -n journalctl -k --since '-60min' -o short-iso --no-pager 2>/dev/null"
        f" | grep '{h.log_prefix}' | tail -400; "
        f"echo '##load'; cut -d' ' -f1-3 /proc/loadavg; uptime -p; "
        + wg.status_command() + "; echo '##end'"
    )


def _sections(out: str) -> dict:
    sec, cur = {}, None
    for line in out.splitlines():
        if line.startswith("##") and line[2:] in ("svc", "timer", "nft", "ss", "est", "log", "load", "wgsvc", "wgdump", "wgaddr", "end"):
            cur = line[2:]
            sec[cur] = []
        elif cur:
            sec[cur].append(line)
    return {k: "\n".join(v) for k, v in sec.items()}


def poll(h: Host) -> Snapshot:
    rc, out, err = sshrun.run(h.ssh, _cmd(h), timeout=30)
    if rc != 0 or "##end" not in out:
        return Snapshot(error=(err.strip() or f"ssh exit {rc}")[:200])
    s = _sections(out)
    snap = Snapshot(ok=True)
    snap.service = s.get("svc", "").strip()
    snap.rollback_pending = s.get("timer", "").strip() == "active"
    nft = s.get("nft", "")
    snap.table_loaded = nft.lstrip().startswith("table inet")
    if snap.table_loaded:
        snap.chains = parse.parse_nft(nft)
    snap.listeners = parse.parse_ss(s.get("ss", ""))
    snap.drops = parse.parse_drops(s.get("log", ""))
    try:
        snap.established = int(s.get("est", "0").strip() or 0)
    except ValueError:
        pass
    ld = s.get("load", "").splitlines()
    snap.load = ld[0] if ld else ""
    snap.uptime = ld[1].replace("up ", "") if len(ld) > 1 else ""
    snap.wgs = wg.parse_status(s.get("wgsvc", ""), s.get("wgdump", ""), s.get("wgaddr", ""))
    return snap


def read_rules_file(h: Host) -> str:
    rc, out, err = sshrun.run(h.ssh, f"sudo -n cat {h.rules_path}")
    if rc != 0:
        raise RuntimeError(err.strip() or f"could not read {h.rules_path}")
    return out


def latest_backup(h: Host) -> Optional[str]:
    rc, out, _ = sshrun.run(h.ssh, f"f=$(ls -1t {h.rules_path}.bak-* 2>/dev/null | head -1); [ -n \"$f\" ] && sudo -n cat \"$f\"")
    return out if rc == 0 and out else None
