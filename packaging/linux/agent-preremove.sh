#!/bin/sh
# $1 is "remove" (DEB) or 0 (RPM) on removal; "upgrade" or 1 on upgrade.
case "$1" in
  remove|0)
    if [ -f /etc/systemd/system/opnrmm-agent.service ]; then
      /usr/bin/opnrmm-agent uninstall || true # also deletes the device's credentials
    fi ;;
esac
exit 0
