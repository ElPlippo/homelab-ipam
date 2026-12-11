#!/bin/sh
# Baut das Frontend neu und startet das IPAM-Backend neu (nach Aenderungen am Code unter /opt/ipam).
set -e
cd /opt/ipam/frontend && npm install --no-audit --no-fund && npx vite build
/opt/ipam/venv/bin/pip install -q -r /opt/ipam/backend/requirements.txt
# Privilegierten Helfer mit aktualisieren (Sicherheitskorrekturen betreffen auch ihn)
sudo install -m 755 -o root -g root /opt/ipam/deploy/ipam-helper /usr/local/sbin/ipam-helper
sudo systemctl restart ipam
echo "IPAM aktualisiert."
