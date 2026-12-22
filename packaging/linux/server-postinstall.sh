#!/bin/sh
# Runs after a DEB or RPM install or upgrade.
set -e
# No service manager (a container or image build): just leave the files in place.
[ -d /run/systemd/system ] || exit 0
if [ -f /etc/systemd/system/opnrmm-server.service ]; then
  # Upgrade: keep the service exactly as the admin configured it.
  systemctl restart opnrmm-server
else
  # Loopback only until the admin chooses how to expose it.
  /opt/opnrmm/opnrmm-server install --listen 127.0.0.1:8080
  cat <<'MSG'

Open http://127.0.0.1:8080 and sign in as "admin". Show the first password with:
  sudo cat /var/lib/opnrmm/initial-admin-password.txt
To let devices reach this server, see:
  https://github.com/aperryman99/opnrmm/blob/main/docs/install.md
MSG
fi
