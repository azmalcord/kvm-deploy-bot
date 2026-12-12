#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo 'Run as root: sudo bash install.sh'; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/azmal-vps-bot
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip docker.io util-linux
systemctl enable --now docker
mkdir -p "$DEST"
cp -a "$SRC"/. "$DEST"/
cd "$DEST"
[ -f .env ] || cp .env.example .env
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt
./build-images.sh
cat >/etc/systemd/system/azmal-vps-bot.service <<UNIT
[Unit]
Description=Azmal Docker VPS Discord Bot
After=network-online.target docker.service
Requires=docker.service
[Service]
Type=simple
WorkingDirectory=$DEST
ExecStart=$DEST/venv/bin/python $DEST/bot.py
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
[Install]
WantedBy=multi-user.target
UNIT
chmod 600 "$DEST/.env"
echo
echo 'Installation files are ready.'
echo "Edit: $DEST/.env"
echo 'Then run: nano /opt/azmal-vps-bot/.env'
echo 'Start: systemctl enable --now azmal-vps-bot'
echo 'Logs: journalctl -u azmal-vps-bot -f'
