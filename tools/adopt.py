#!/usr/bin/env python3
"""Adopt an existing host ruleset for fw-console: add per-rule counters and the managed-rule block.

usage: adopt.py IN.nft OUT.nft   (idempotent)
"""
import re
import sys

sys.path.insert(0, __file__.rsplit("/tools/", 1)[0])
from fwconsole import rules  # noqa: E402


def adopt(text: str) -> str:
    out, in_chain = [], False
    for line in text.splitlines():
        s = line.strip()
        if re.match(r"chain \S+ \{", s):
            in_chain = True
        elif s == "}":
            in_chain = False
        elif in_chain and not s.startswith(("type ", "#")) and "counter" not in s:
            if re.search(r"\b(accept|drop)$", s):
                line = re.sub(r"\b(accept|drop)$", r"counter \1", line)
            elif s.startswith("limit rate") and " log " in s:
                out.append(line)
                line = re.match(r"\s*", line).group(0) + "counter drop"
        out.append(line)
        if s == 'iifname "lo" accept' or s == 'iifname "lo" counter accept':
            if not rules.has_block(text):
                out.append("")
                out.append(rules.render_block([]))
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    src, dst = sys.argv[1:3]
    open(dst, "w").write(adopt(open(src).read()))
