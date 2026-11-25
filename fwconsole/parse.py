"""Parsers for remote command output (nft -a list table, ss, journalctl, /proc)."""
import re
from collections import Counter
from dataclasses import dataclass
from typing import List, Optional

_CTR = re.compile(r"\s*counter packets (\d+) bytes (\d+)")
_HANDLE = re.compile(r"\s*# handle (\d+)\s*$")


@dataclass
class LiveRule:
    chain: str
    text: str
    packets: int
    bytes: int
    handle: int


@dataclass
class Chain:
    name: str
    policy: str
    rules: List[LiveRule]


def parse_nft(text: str) -> List[Chain]:
    chains: List[Chain] = []
    cur: Optional[Chain] = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"chain (\S+) \{", line)
        if m:
            cur = Chain(m.group(1), "", [])
            chains.append(cur)
            continue
        if cur is None:
            continue
        if line.startswith("type ") and "policy" in line:
            cur.policy = re.search(r"policy (\w+)", line).group(1)
            continue
        h = _HANDLE.search(raw)
        if not h:
            continue
        body = raw[:h.start()].strip()
        c = _CTR.search(body)
        pk = int(c.group(1)) if c else 0
        by = int(c.group(2)) if c else 0
        body = _CTR.sub("", body, count=1).strip()
        cur.rules.append(LiveRule(cur.name, body, pk, by, int(h.group(1))))
    return chains


@dataclass
class Listener:
    proto: str
    bind: str
    port: int
    proc: str


def parse_ss(text: str) -> List[Listener]:
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        local = f[4]
        bind, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        m = re.search(r'\(\("([^"]+)"', line)
        out.append(Listener(f[0], bind.strip("[]"), int(port), m.group(1) if m else ""))
    return sorted(out, key=lambda x: (x.port, x.proto, x.bind))


@dataclass
class Drop:
    time: str
    iface: str
    src: str
    proto: str
    dport: str


_KV = re.compile(r"(\w+)=(\S*)")


def parse_drops(text: str) -> List[Drop]:
    out = []
    for line in text.splitlines():
        if " drop: " not in line:
            continue
        kv = dict(_KV.findall(line))
        if "SRC" not in kv and "SRC" not in line:
            continue
        t = line.split()[0]
        out.append(Drop(t[11:19] if len(t) >= 19 else t, kv.get("IN", ""), kv.get("SRC", "?"),
                        kv.get("PROTO", "?"), kv.get("DPT", "")))
    return out


def top_sources(drops: List[Drop], n: int = 10):
    c = Counter(d.src for d in drops)
    rows = []
    for src, cnt in c.most_common(n):
        ports = Counter(f"{d.proto}/{d.dport}" if d.dport else d.proto for d in drops if d.src == src)
        rows.append((src, cnt, ", ".join(p for p, _ in ports.most_common(4))))
    return rows


def human_bytes(n: int) -> str:
    x = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if x < 1024 or unit == "GB":
            return f"{int(x)} {unit}" if unit == "B" else f"{x:.1f} {unit}"
        x /= 1024
    return f"{n} B"
