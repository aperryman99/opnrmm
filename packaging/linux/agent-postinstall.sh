#!/bin/sh
# Runs after a DEB or RPM install or upgrade.
set -e
[ -d /run/systemd/system ] || exit 0
if [ -f /etc/systemd/system/opnrmm-agent.service ]; then
  systemctl restart opnrmm-agent
else
  cat <<'MSG'

To connect this device, create a token under "Add device" in the dashboard and run:
  sudo opnrmm-agent install --server https://your-server --token TOKEN
MSG
fi
