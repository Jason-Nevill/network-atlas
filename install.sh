#!/bin/sh
# Installs Network Atlas as a systemd service. Options after the script name go to Network Atlas: sudo sh install.sh --listen 0.0.0.0
set -eu
[ "$(id -u)" = 0 ] || { echo "Please run it with sudo." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This needs systemd." >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "This needs Python 3.9 or newer." >&2; exit 1; }
command -v ping >/dev/null || echo "Note: 'ping' is missing. Devices without an open port will not be found." >&2
here=$(cd "$(dirname "$0")" && pwd)
for word in "$@"; do case $word in *[!A-Za-z0-9.:/_-]*) echo "This option cannot be used here: $word" >&2; exit 1;; esac; done
install -d /opt/network-atlas/web
install -m 644 "$here/network_atlas.py" /opt/network-atlas/
install -m 644 "$here"/web/* /opt/network-atlas/web/
[ -e /etc/network-atlas.env ] || install -m 600 /dev/null /etc/network-atlas.env
cat > /etc/systemd/system/network-atlas.service <<UNIT
[Unit]
Description=Network Atlas
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/bin/env python3 -B /opt/network-atlas/network_atlas.py serve --data /var/lib/network-atlas/network-atlas.db $*
EnvironmentFile=/etc/network-atlas.env
DynamicUser=yes
StateDirectory=network-atlas
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable network-atlas.service
systemctl restart network-atlas.service
echo "Network Atlas runs on port 8095. Secrets go into /etc/network-atlas.env. To remove it: systemctl disable --now network-atlas; rm -r /opt/network-atlas /etc/systemd/system/network-atlas.service"
