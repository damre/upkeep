#!/usr/bin/env bash
# Install or update Upkeep on Debian, Ubuntu or Arch. Settings in /etc/upkeep and /var/lib/upkeep are kept.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run this with sudo"; exit 1; }
cd "$(dirname "$(readlink -f "$0")")"
. /etc/os-release
[[ "$ID" == debian || "$ID" == ubuntu || "$ID" == arch ]] || { echo "Upkeep supports Debian, Ubuntu and Arch only"; exit 1; }
[[ "$ID" != arch ]] || command -v python3 >/dev/null || { echo "Install Python first: pacman -S python"; exit 1; }
command -v docker >/dev/null && docker compose version >/dev/null || { echo "Install Docker with the compose plugin first"; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or newer is needed"; exit 1; }
python3 -c 'import venv, ensurepip' 2>/dev/null || { apt-get update; apt-get install -y python3-venv; }

# The service runs as root, so its code must not be writable by a normal user
install -d -m 755 /opt/upkeep
rm -rf /opt/upkeep/upkeep.new
cp -r upkeep /opt/upkeep/upkeep.new
install -m 644 requirements.txt /opt/upkeep/requirements.txt
install -m 755 deploy/prepare.sh /opt/upkeep/prepare.sh
/opt/upkeep/prepare.sh
/opt/upkeep/venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
rm -rf /opt/upkeep/upkeep && mv /opt/upkeep/upkeep.new /opt/upkeep/upkeep
chown -R root:root /opt/upkeep && chmod -R go-w,a+rX /opt/upkeep

install -d -m 700 /etc/upkeep
[[ -f /etc/upkeep/upkeep.env ]] || install -m 600 deploy/upkeep.env /etc/upkeep/upkeep.env
# Restarts services after a library fix. Ubuntu Server has it, Debian does not by default. Upkeep does its own check on Arch
[[ "$ID" == arch ]] || command -v needrestart >/dev/null || { apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y needrestart; }
if [[ -d /etc/needrestart/conf.d ]]; then  # do not restart Upkeep in the middle of its own upgrade
  echo '$nrconf{override_rc}{qr(^upkeep\.service$)} = 0;' > /etc/needrestart/conf.d/upkeep.conf
fi
install -m 644 deploy/upkeep.service /etc/systemd/system/upkeep.service
systemctl daemon-reload
systemctl enable --quiet upkeep
systemctl restart upkeep
sleep 2
systemctl is-active --quiet upkeep || { journalctl -u upkeep -n 30 --no-pager; exit 1; }
echo "Upkeep is running on http://127.0.0.1:$(sed -n 's/^UPKEEP_PORT=//p' /etc/upkeep/upkeep.env | grep . || echo 8787)"
