#!/bin/sh
set -eu
project=ksip-registrar-nat-lab
compose=lab/registrar-nat/compose.yml
mkdir -p artifacts/registrar-nat
rm -f artifacts/registrar-nat/bob-call-ready artifacts/registrar-nat/bob-call-done artifacts/registrar-nat/bob-unexpected-invites artifacts/registrar-nat/alice-call-done
cleanup() { docker compose -p "$project" -f "$compose" down --volumes --remove-orphans >/dev/null || :; }
trap cleanup EXIT INT TERM
docker compose -p "$project" -f "$compose" build alice bob
docker compose -p "$project" -f "$compose" up --build -d ksip
docker compose -p "$project" -f "$compose" up --build -d bob
docker compose -p "$project" -f "$compose" run --rm --no-deps alice
status=$(docker wait "$(docker compose -p "$project" -f "$compose" ps -aq bob)")
[ "$status" = 0 ]
[ "$(cat artifacts/registrar-nat/bob-unexpected-invites)" = 0 ]
echo 'PASS received UDP registration and call lab'
