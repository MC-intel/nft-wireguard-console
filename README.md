# nft-wireguard-console (fw-console)

A GTK4 / libadwaita desktop app that monitors and configures **nftables host firewalls** and a **WireGuard
mesh** across a handful of Linux machines, over plain ssh. I built it for my own home lab (a workstation, a
headless server, a Raspberry Pi and a phone, all on one mesh) because editing firewalls over ssh is the kind
of job where one typo costs you the machine.

Nothing is installed on the managed hosts beyond the firewall units already there.

## The problem it is really about

Changing a firewall on a remote box is risky because **the safety net lives on the same connection you might
cut**. The interesting part of this project is the *safe apply* flow, which puts the safety net on the host:

1. Upload the candidate ruleset and syntax-check it with `nft -c`.
2. Arm a **host-side** systemd timer (75 s) that re-runs the host's firewall service, which reloads the old
   on-disk file.
3. Load the new rules live, then open a *fresh, non-multiplexed* ssh connection to prove you can still get in.
4. Press **Keep** (a timestamped backup is made, the file replaced, the timer stopped) or **Revert**.
   Do nothing, or lose the app or the network, and the host reverts itself.

Tested: a rule that locks out ssh is rolled back on failed verification, and healed by the timer when the
app "dies" mid-change.

## Features

* **Overview** per host: firewall state, input policy, packets dropped since load, blocks in the last hour,
  established connections, load, and whether a revert is pending. Refreshes every 5 s with one ssh round trip per host.
* **Rules**: add, edit, reorder, disable and delete rules (interface, protocol, ports, source CIDR,
  accept/drop/reject, comment) with live hit counters. Managed rules live between
  `# BEGIN/END fwconsole-managed` markers at the top of the input chain, so a drop there beats a later accept.
  Fields are validated and re-rendered, never pasted into the file, because root loads it.
* **Blocked** traffic from the kernel log (top sources, recent drops), **Listening** sockets, and a **Raw file** editor.
* **WireGuard** tab and a one-click **mesh builder**: key generation on each node, peers, firewall holes, `wg-quick`
  units, all idempotent. Private keys are generated on, and never leave, the node.

## Design decisions worth reading

| Decision | Reason |
|---|---|
| Rollback timer runs **on the host** | The client can crash, lose Wi-Fi or be closed; the host can't be |
| Verify with a **fresh** ssh connection | An existing multiplexed connection survives a rule that blocks new ones |
| Private keys never reach the app: configs are read with the key masked as `@PRIVATE_KEY@` and written back through a host-side script that re-inserts it | The workstation never holds the mesh's secrets |
| Unsupported WireGuard confs (PresharedKey, PostUp hooks) are shown **read-only**, not rewritten | A tool that silently drops options it doesn't understand is dangerous |
| `AllowedIPs` broader than /8 are refused | A peer must not be able to capture the default route |
| Rules are structured data rendered to text, never string-pasted | The ruleset is loaded as root |
| All hosts and the mesh come from a TOML file | No addresses or keys in code (`config.example.toml`) |

## Run it

```sh
cp config.example.toml ~/.config/fw-console/config.toml    # edit hosts and mesh
./fw-console                                               # or ./install.sh for an Activities launcher
python3 -m fwconsole.wgmesh plan|up|status                 # mesh from the command line
python3 -m fwconsole.apply <host-key> FILE.nft             # safe apply without the GUI
```

Needs Python 3.11+, PyGObject with GTK 4 and libadwaita, and ssh key access with passwordless sudo on the hosts.

### Adopting an existing host
A ruleset needs per-rule `counter`s and the marker block: `python3 tools/adopt.py IN.nft OUT.nft` (idempotent),
then apply the result with `fwconsole.apply`.

## Tests

```sh
PYTHONPATH=. python3 -m unittest discover -s tests    # 19 tests: rule model, nft and log parsers, WireGuard conf/status
```
