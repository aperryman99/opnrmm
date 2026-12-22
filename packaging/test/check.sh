#!/usr/bin/env bash
# Checks an installed server and agent end to end over the public API.
#   check.sh token PASSWORD           wait for the server, sign in, print a new enrollment token
#   check.sh device PASSWORD VERSION  wait for one online device on VERSION and run a script on it
# Needs curl and jq.
set -euo pipefail
base=http://127.0.0.1:8080
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT
api() { curl -fsS -b "$jar" -c "$jar" -H 'X-Requested-With: opnrmm' -H 'Content-Type: application/json' "$@" | tr -d '\r'; }
retry() { # description command...
  local what=$1; shift
  for _ in $(seq 60); do if "$@"; then return 0; fi; sleep 1; done
  echo "timed out waiting for: $what" >&2; return 1
}
healthy() { curl -fsS "$base/api/health" >/dev/null 2>&1; }
retry "server health" healthy
api -d "$(jq -n --arg p "$2" '{username:"admin",password:$p}')" "$base/api/login" >/dev/null

case $1 in
  token) api -d '{"label":"ci","site":"CI"}' "$base/api/enroll-tokens" | jq -r .token ;;
  device)
    id=
    online() {
      id=$(api "$base/api/devices" | jq -r --arg v "$3" '[.[] | select(.online and .agent_version == $v)] | if length == 1 then .[0].id else empty end' | tr -d '\r')
      [ -n "$id" ]
    }
    retry "device online on $3" online "$@"
    job=$(api -d "$(jq -n --arg d "$id" '{device_ids:[$d],name:"ci",shell:"auto",script:"echo installer-ok"}')" "$base/api/run" | jq -r '.[0].id' | tr -d '\r')
    succeeded() { api "$base/api/jobs/$job" | jq -e '.status == "success" and (.stdout | contains("installer-ok"))' >/dev/null; }
    retry "script result" succeeded
    echo "OK: device $id is online on $3 and ran a script" ;;
esac
