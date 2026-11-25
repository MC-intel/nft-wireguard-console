#!/usr/bin/env bash
# Install the desktop launcher for the current user.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p ~/.local/share/applications
cat > ~/.local/share/applications/fw-console.desktop <<DESK
[Desktop Entry]
Type=Application
Name=Firewall Console
Comment=Monitor and configure nftables host firewalls
Exec=$here/fw-console
Icon=security-high
Terminal=false
Categories=System;Security;Network;
StartupWMClass=io.github.mcintel.FwConsole
DESK
update-desktop-database ~/.local/share/applications 2>/dev/null || true
echo "Installed: Firewall Console (search for it in Activities)"
