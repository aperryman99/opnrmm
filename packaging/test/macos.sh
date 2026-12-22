#!/usr/bin/env bash
# Installs, upgrades and removes the PKG installers on this (disposable!) Mac.
# Usage: sudo packaging/test/macos.sh VERSION
set -euxo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=$1
cd "$here/../../out"
data="/Library/Application Support/OPNRMM/server"
add() { installer -pkg "opnrmm-$1-${version#v}-macos-universal.pkg" -target /; }
export PATH=/usr/local/bin:$PATH

add server
for _ in $(seq 30); do [ -s "$data/initial-admin-password.txt" ] && break; sleep 1; done
pw=$(cat "$data/initial-admin-password.txt")
[ "$(stat -f %Lp "$data")" = 700 ]
token=$("$here/check.sh" token "$pw")
add agent
opnrmm-agent install --server http://127.0.0.1:8080 --token "$token"
"$here/check.sh" device "$pw" "$version"
curl -fsS http://127.0.0.1:8080/download/opnrmm-agent-windows-amd64.exe -o /dev/null # bundled agents

opnrmm-server install --listen 127.0.0.1:8080 --public-url http://rmm.test:8080
add server; add agent
grep -q rmm.test /Library/LaunchDaemons/opnrmm-server.plist
"$here/check.sh" device "$pw" "$version"

opnrmm-agent uninstall; opnrmm-server uninstall
[ ! -e /Library/LaunchDaemons/opnrmm-agent.plist ] && [ ! -e /Library/LaunchDaemons/opnrmm-server.plist ]
[ -s "$data/opnrmm.db" ]
