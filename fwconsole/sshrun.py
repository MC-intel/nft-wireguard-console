"""Thin ssh wrapper. Uses the user's ssh config/keys; BatchMode so it never prompts."""
import os
import subprocess
from typing import Optional, Tuple

_RUNTIME = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"


def _base(mux: bool, connect_timeout: int):
    args = ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={connect_timeout}"]
    if mux:
        args += ["-o", "ControlMaster=auto", "-o", f"ControlPath={_RUNTIME}/fwc-%C",
                 "-o", "ControlPersist=120"]
    else:
        args += ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
    return args


def run(alias: str, command: str, stdin: Optional[str] = None, timeout: int = 25,
        mux: bool = True, connect_timeout: int = 6) -> Tuple[int, str, str]:
    """Run `command` on `alias`. Returns (returncode, stdout, stderr); rc 255 = ssh failure/timeout."""
    try:
        p = subprocess.run(_base(mux, connect_timeout) + [alias, command], input=stdin,
                           capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 255, "", f"timed out after {timeout}s"


def reachable_fresh(alias: str) -> bool:
    """True if a brand-new (non-multiplexed) connection works - established flows would hide a lockout."""
    rc, out, _ = run(alias, "echo ok", mux=False, timeout=12, connect_timeout=8)
    return rc == 0 and out.strip() == "ok"
