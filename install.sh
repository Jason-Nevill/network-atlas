#!/bin/sh
# Installs Network Atlas as a systemd service. Options after the script name go to Network Atlas: sudo sh install.sh --listen 0.0.0.0
# Running it again updates the program and keeps the data. Data of version 1 is taken over.
set -eu
[ "$(id -u)" = 0 ] || { echo "Please run it with sudo." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This needs systemd." >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "This needs Python 3.10 or newer." >&2; exit 1; }
python3 -c 'import ensurepip, venv' 2>/dev/null || { echo "Python's venv is missing. On Debian and Ubuntu: apt install python3-venv" >&2; exit 1; }
command -v nmap >/dev/null || echo "Note: 'nmap' is not installed, so services and systems are not identified. It can be added at any time, followed by: systemctl restart network-atlas" >&2
here=$(cd "$(dirname "$0")" && pwd)
for word in "$@"; do case $word in *[!A-Za-z0-9.:/_-]*) echo "This option cannot be used here: $word" >&2; exit 1;; esac; done

# Everything new is prepared beside the running version, which goes on until the last moment.
new=/opt/network-atlas.new
rm -rf "$new"
trap 'rm -rf "$new"' EXIT
install -d "$new"
cp -R "$here/atlas" "$new/"
find "$new" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$new"
python3 -m venv "$new/venv"
"$new/venv/bin/pip" install --quiet --disable-pip-version-check -r "$here/requirements.lock"
(cd "$new" && venv/bin/python -m atlas --version >/dev/null)

unit=/etc/systemd/system/network-atlas.service
old=/opt/network-atlas.old
rm -f "$unit.old"
[ ! -e "$unit" ] || cp -p "$unit" "$unit.old"
[ -e /etc/network-atlas.env ] || install -m 600 /dev/null /etc/network-atlas.env
cat > "$new/network-atlas.service" <<UNIT
[Unit]
Description=Network Atlas
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
TimeoutStartSec=120
ExecStart=/opt/network-atlas/venv/bin/python -B -m atlas serve --data /var/lib/network-atlas/atlas.db $*
WorkingDirectory=/opt/network-atlas
EnvironmentFile=/etc/network-atlas.env
DynamicUser=yes
StateDirectory=network-atlas
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT

# If the new version does not get as far as showing its page, the earlier one comes back.
back() {
    trap - EXIT
    echo "The new version did not start. Its last messages:" >&2
    journalctl -u network-atlas.service -n 15 --no-pager -o cat >&2 || true
    systemctl stop network-atlas.service 2>/dev/null || true
    rm -rf "$new"
    if [ "$placed" = yes ]; then  # only then is the folder the new one
        rm -rf /opt/network-atlas
        [ ! -e "$old" ] || mv "$old" /opt/network-atlas
    fi
    if [ -e "$unit.old" ]; then
        mv "$unit.old" "$unit"
        systemctl daemon-reload
        systemctl start network-atlas.service && echo "The earlier version runs again." >&2
    else
        systemctl disable --quiet network-atlas.service 2>/dev/null || true
        rm -f "$unit"
        systemctl daemon-reload
    fi
    exit 1
}
rm -rf "$old"
placed=no
trap back EXIT
systemctl stop network-atlas.service 2>/dev/null || true
[ ! -e /opt/network-atlas ] || mv /opt/network-atlas "$old"
placed=yes
mv "$new" /opt/network-atlas
mv /opt/network-atlas/network-atlas.service "$unit"
systemctl daemon-reload
systemctl enable --quiet network-atlas.service
systemctl start network-atlas.service
trap - EXIT
rm -f "$unit.old"
echo "Network Atlas runs on port 8095. Secrets go into /etc/network-atlas.env. The program before this one is in /opt/network-atlas.old."
echo "To remove it: systemctl disable --now network-atlas; rm -r /opt/network-atlas* /etc/systemd/system/network-atlas.service"
