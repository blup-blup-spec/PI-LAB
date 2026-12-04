#!/bin/bash
# Run on the Pi:  sudo bash install.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$(readlink -f "$0")")"
for f in analyze.py enrich.py rules.yml rules.yar keys.yml scan_filter.py dashboard.py; do
  [ -f "$f" ] || { echo "missing file: $f"; exit 1; }
done
python3 -c "import yaml, yara" || { echo "install python3-yaml python3-yara first"; exit 1; }

id phishlab >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin phishlab
install -d -m 755 /opt/phishlab /etc/phishlab
install -d -m 750 -o phishlab -g phishlab /var/lib/phishlab /var/lib/phishlab/work /var/lib/phishlab/quarantine
install -m 644 analyze.py enrich.py rules.yml rules.yar scan_filter.py dashboard.py /opt/phishlab/
install -m 640 -g phishlab keys.yml /opt/phishlab/keys.yml
[ -s /etc/phishlab/dash.pass ] || python3 -c "import secrets; print(secrets.token_urlsafe(12))" > /etc/phishlab/dash.pass
chgrp phishlab /etc/phishlab/dash.pass; chmod 640 /etc/phishlab/dash.pass

cat > /etc/systemd/system/phishlab-dashboard.service <<'UNIT'
[Unit]
Description=PhishLab dashboard
After=network.target

[Service]
User=phishlab
ExecStart=/usr/bin/python3 /opt/phishlab/dashboard.py
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
InaccessiblePaths=/opt/phishlab/keys.yml

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable phishlab-dashboard
systemctl restart phishlab-dashboard

[ -f /etc/postfix/master.cf.before-phishlab ] || cp /etc/postfix/master.cf /etc/postfix/master.cf.before-phishlab
postconf -M "phishscan/unix=phishscan unix - n n - 1 pipe flags=q user=phishlab null_sender= argv=/usr/bin/python3 /opt/phishlab/scan_filter.py --sender=\${sender} -- \${recipient}"
postconf -P "smtp/inet/content_filter=phishscan:dummy"
postfix check
systemctl restart postfix
echo
echo "Installed. Dashboard: http://$(hostname -I | awk '{print $1}'):8088   user: analyst"
echo "See the password with:  sudo cat /etc/phishlab/dash.pass"
