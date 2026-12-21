#!/bin/sh
set -eu
# Run from the repository root using an already built ksip:lab and services.wasm.
mkdir -p artifacts/services
rm -f artifacts/services/upstream.pcap artifacts/services/containers.log
cleanup() {
  result=$?
  trap - EXIT
  docker compose -p ksip-services -f lab/services/compose.yml logs --no-color > artifacts/services/containers.log 2>&1 || true
  docker compose -p ksip-services -f lab/services/compose.yml down --volumes >> artifacts/services/containers.log 2>&1 || true
  exit "$result"
}
trap cleanup EXIT
# Verify real positive/negative rows, least-privilege grants and real outages.
docker compose -p ksip-services -f lab/services/compose.yml up -d --build --wait --wait-timeout 120 rest postgres-adapter mariadb-adapter
docker compose -p ksip-services -f lab/services/compose.yml exec -T rest python3 /lab/adapter/check.py
docker compose -p ksip-services -f lab/services/compose.yml exec -T postgres-adapter python3 /lab/adapter/grant_check.py
docker compose -p ksip-services -f lab/services/compose.yml exec -T mariadb-adapter python3 /lab/adapter/grant_check.py
docker compose -p ksip-services -f lab/services/compose.yml stop postgres mariadb
docker compose -p ksip-services -f lab/services/compose.yml exec -T rest python3 /lab/adapter/check.py outage
docker compose -p ksip-services -f lab/services/compose.yml up -d --no-deps --wait --wait-timeout 120 postgres mariadb
docker compose -p ksip-services -f lab/services/compose.yml restart rest postgres-adapter mariadb-adapter
docker compose -p ksip-services -f lab/services/compose.yml up -d --no-deps --wait --wait-timeout 120 rest postgres-adapter mariadb-adapter
# Start the server and real SIPp UAS after the backend counters are reset.
docker compose -p ksip-services -f lab/services/compose.yml up -d --build --wait --wait-timeout 120 ksip upstream capture
docker compose -p ksip-services -f lab/services/compose.yml build probe
docker compose -p ksip-services -f lab/services/compose.yml run --rm --no-deps probe
