#!/usr/bin/env bash
# Installs, upgrades and removes the DEB or RPM packages on this (disposable!) machine.
# Usage: sudo packaging/test/linux.sh deb|rpm VERSION
set -euxo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fmt=$1 version=$2
cd "$here/../../out"
server=./opnrmm-server-${version#v}-linux-amd64.$fmt agent=./opnrmm-agent-${version#v}-linux-amd64.$fmt
if [ "$fmt" = deb ]; then
  add() { apt-get install -y --reinstall "$1"; }; del() { apt-get remove -y "$1"; }
else
  # The packages are unsigned, so dnf must be told to accept that.
  add() { local cmd=install; if rpm -q "$(rpm -qp --nosignature --qf '%{NAME}' "$1")" >/dev/null; then cmd=reinstall; fi
          dnf $cmd -y --nogpgcheck "$1"; }
  del() { dnf remove -y "$1"; }
fi

add "$server"
for _ in $(seq 30); do [ -s /var/lib/opnrmm/initial-admin-password.txt ] && break; sleep 1; done
pw=$(cat /var/lib/opnrmm/initial-admin-password.txt)
[ "$(stat -c %a /var/lib/opnrmm)" = 700 ]
token=$("$here/check.sh" token "$pw")
add "$agent"
opnrmm-agent install --server http://127.0.0.1:8080 --token "$token"
"$here/check.sh" device "$pw" "$version"
curl -fsS http://127.0.0.1:8080/download/opnrmm-agent-windows-amd64.exe -o /dev/null # bundled agents

# Changing flags with a second install must work and survive a package upgrade.
opnrmm-server install --listen 127.0.0.1:8080 --public-url http://rmm.test:8080
add "$server"; add "$agent"
grep -q rmm.test /etc/systemd/system/opnrmm-server.service
"$here/check.sh" device "$pw" "$version"

del opnrmm-agent; del opnrmm-server
[ ! -e /etc/systemd/system/opnrmm-agent.service ] && [ ! -e /etc/systemd/system/opnrmm-server.service ]
[ ! -e /etc/opnrmm/agent.json ] && [ -s /var/lib/opnrmm/opnrmm.db ]
if pgrep -f 'opnrmm-(server|agent) run'; then echo "still running" >&2; exit 1; fi
