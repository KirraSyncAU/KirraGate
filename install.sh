#!/bin/bash
# KirraGate Debian installer: dashboard only. OPNsense itself installs
# separately on the firewall box/VM.
set -e
apt-get update && apt-get install -y python3
mkdir -p /opt/kirragate/assets
cp app.py README.md LICENSE /opt/kirragate/
cp assets/icon.webp /opt/kirragate/assets/
cat > /etc/systemd/system/kirragate.service <<'UNIT'
[Unit]
Description=KirraGate setup wizard
After=network.target
[Service]
WorkingDirectory=/opt/kirragate
ExecStart=/usr/bin/python3 /opt/kirragate/app.py
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now kirragate
echo "KirraGate: http://$(hostname -I | awk '{print $1}'):8769/ (LAN only)"
