"""Managed hosts and the WireGuard mesh come from a TOML file, never from code.

Search order: $FW_CONSOLE_CONFIG, ./fw-console.toml, ~/.config/fw-console/config.toml.
See config.example.toml.
"""
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List


@dataclass(frozen=True)
class Host:
    key: str          # short id, also the UI page name
    label: str        # display name
    ssh: str          # ssh alias from ~/.ssh/config
    table: str        # nftables table name (family inet)
    rules_path: str   # persistent ruleset on the host
    service: str      # systemd unit that loads rules_path at boot
    log_prefix: str   # kernel log prefix of the final log rule


def config_path() -> Path:
    for p in (os.environ.get("FW_CONSOLE_CONFIG"), "fw-console.toml",
              os.path.expanduser("~/.config/fw-console/config.toml")):
        if p and Path(p).is_file():
            return Path(p)
    raise FileNotFoundError("no fw-console config found; copy config.example.toml to "
                            "~/.config/fw-console/config.toml (or set FW_CONSOLE_CONFIG)")


def load(path=None) -> dict:
    return tomllib.loads(Path(path or config_path()).read_text())


def load_mesh(cfg: dict) -> dict:
    return cfg.get("mesh", {})


def hosts_from(cfg: dict) -> List[Host]:
    return [Host(h["key"], h.get("label", h["key"]), h.get("ssh", h["key"]), h["table"], h["rules_path"],
                 h["service"], h["log_prefix"]) for h in cfg.get("host", [])]


try:
    _CFG = load()
except FileNotFoundError:          # allow importing the library (tests, docs) without a config
    _CFG = {}
HOSTS: List[Host] = hosts_from(_CFG)
BY_KEY: Dict[str, Host] = {h.key: h for h in HOSTS}
