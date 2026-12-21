#!/bin/sh
set -eu
project=ksip-registered-failure-lab
base=lab/registrar/call.compose.yml
override=lab/registrar/call-failure.compose.yml
mkdir -p artifacts/registered-call
rm -f artifacts/registered-call/bob-failure-ready artifacts/registered-call/bob-failure-invites artifacts/registered-call/alice-failure-done
cleanup() { docker compose -p "$project" -f "$base" -f "$override" down --volumes >/dev/null || true; }
trap cleanup EXIT
docker compose -p "$project" -f "$base" -f "$override" build alice bob
docker compose -p "$project" -f "$base" -f "$override" up --build -d ksip
docker compose -p "$project" -f "$base" -f "$override" up -d bob
docker compose -p "$project" -f "$base" -f "$override" run --rm --no-deps alice
status=$(docker wait "$(docker compose -p "$project" -f "$base" -f "$override" ps -aq bob)")
[ "$status" = 0 ] || { echo 'FAIL Bob observer'; exit 1; }
[ "$(cat artifacts/registered-call/bob-failure-invites)" = 0 ] || { echo 'FAIL downstream denial'; exit 1; }
echo 'PASS admitted guest failure and rejected source'
