#!/bin/sh
# Runs only on the isolated synthetic REGISTER/calling network.
set -eu
project=ksip-registered-call-lab
compose=lab/registrar/call.compose.yml
mkdir -p artifacts/registered-call
rm -f artifacts/registered-call/bob-call-ready artifacts/registered-call/bob-call-done \
  artifacts/registered-call/bob-unexpected-invites artifacts/registered-call/alice-call-done
cleanup() {
  docker compose -p "$project" -f "$compose" down --volumes >/dev/null || true
}
trap cleanup EXIT
docker compose -p "$project" -f "$compose" build --no-cache alice bob
docker compose -p "$project" -f "$compose" up --build -d ksip
docker compose -p "$project" -f "$compose" up --build -d bob
docker compose -p "$project" -f "$compose" run --rm --no-deps alice
status=$(docker wait "$(docker compose -p "$project" -f "$compose" ps -aq bob)")
[ "$status" = 0 ] || { echo 'FAIL Bob SIPp UAS'; exit 1; }
[ "$(cat artifacts/registered-call/bob-unexpected-invites)" = 0 ] || { echo 'FAIL downstream denial'; exit 1; }
echo 'PASS registered call and denial lab'

