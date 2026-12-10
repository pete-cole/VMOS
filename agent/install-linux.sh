#!/bin/bash
# Run as root INSIDE the guest. Works on any systemd Linux with Python 3.8+.
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }
install -d -m 0755 /usr/local/lib/vmos-agent
install -m 0755 "$D/vmos_agent.py" /usr/local/lib/vmos-agent/vmos_agent.py
install -d -m 0700 /var/lib/vmos-agent/inbox
install -d -m 1777 /var/spool/vmos/outbox
cat > /etc/systemd/system/vmos-agent.service <<'U'
[Unit]
Description=VMOS guest agent
ConditionPathExists=/dev/virtio-ports/org.vmos.agent
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/vmos-agent/vmos_agent.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload && systemctl enable vmos-agent && systemctl restart vmos-agent      # restart, so re-running this installer also switches to a newer helper
echo "Installed. Drop files in /var/spool/vmos/outbox to offer them to the host."
echo "Files from other VMs arrive in /var/lib/vmos-agent/inbox. Optional config: /etc/vmos-agent.json"
