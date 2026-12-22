#!/bin/sh
# $1 is "remove" (DEB) or 0 (RPM) on removal; "upgrade" or 1 on upgrade.
case "$1" in
  remove|0)
    if [ -f /etc/systemd/system/opnrmm-server.service ]; then
      /opt/opnrmm/opnrmm-server uninstall || true # data in /var/lib/opnrmm is kept
    fi ;;
esac
exit 0
