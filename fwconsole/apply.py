"""Safe apply: validate -> arm server-side rollback timer -> load -> verify fresh ssh -> commit/rollback.

The rollback is a transient systemd timer *on the host* that re-runs the host's firewall service
(which loads the old on-disk file). If this app, the network or the workstation dies mid-change, the host heals itself.
The on-disk file is only replaced at commit time.
"""
import sys

from . import sshrun
from .hosts import BY_KEY, Host

STAGE = "/tmp/fwc-new.nft"
ROLLBACK_UNIT = "fwc-rollback"


class ApplyError(Exception):
    pass


def _sh(h: Host, script: str, stdin=None, timeout=30):
    rc, out, err = sshrun.run(h.ssh, script, stdin=stdin, timeout=timeout)
    if rc != 0:
        raise ApplyError((err or out).strip() or f"remote command failed (exit {rc})")
    return out


def start_trial(h: Host, text: str, seconds: int = 60) -> None:
    """Upload, syntax-check, arm rollback, load the new rules live. Does NOT touch the on-disk file."""
    if "table inet " + h.table not in text:
        raise ApplyError(f"Ruleset must define 'table inet {h.table}'")
    script = (
        "set -e; umask 077; "
        f"cat > {STAGE}; "
        f"sudo -n nft -c -f {STAGE}; "
        f"sudo -n systemctl stop {ROLLBACK_UNIT}.timer {ROLLBACK_UNIT}.service 2>/dev/null || true; "
        f"sudo -n systemd-run --quiet --unit={ROLLBACK_UNIT} --on-active={int(seconds)} "
        f"\"$(command -v systemctl)\" restart {h.service}; "
        f"sudo -n nft -f {STAGE}"
    )
    _sh(h, script, stdin=text)


def verify(h: Host) -> bool:
    return sshrun.reachable_fresh(h.ssh)


def commit(h: Host) -> None:
    script = (
        "set -e; "
        f"sudo -n systemctl stop {ROLLBACK_UNIT}.timer {ROLLBACK_UNIT}.service 2>/dev/null || true; "
        f"sudo -n cp -p {h.rules_path} {h.rules_path}.bak-$(date +%Y%m%d-%H%M%S); "
        f"sudo -n install -m 0644 {STAGE} {h.rules_path}; "
        f"sudo -n systemctl reload {h.service}; "
        f"ls -1t {h.rules_path}.bak-* | tail -n +11 | xargs -r sudo -n rm --; "
        f"rm -f {STAGE}"
    )
    _sh(h, script)


def rollback(h: Host) -> None:
    script = (
        f"sudo -n systemctl stop {ROLLBACK_UNIT}.timer {ROLLBACK_UNIT}.service 2>/dev/null || true; "
        f"sudo -n systemctl restart {h.service}; rm -f {STAGE}"
    )
    _sh(h, script)


def apply_unattended(h: Host, text: str, seconds: int = 45) -> bool:
    """CLI path: trial, verify with a fresh connection, commit or roll back. True if committed."""
    start_trial(h, text, seconds)
    if verify(h):
        commit(h)
        return True
    rollback(h)
    return False


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] not in BY_KEY:
        print(f"usage: python -m fwconsole.apply {{{'|'.join(BY_KEY)}}} FILE.nft", file=sys.stderr)
        return 2
    text = open(argv[1]).read()
    try:
        ok = apply_unattended(BY_KEY[argv[0]], text)
    except ApplyError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print("committed" if ok else "verification failed - rolled back")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
