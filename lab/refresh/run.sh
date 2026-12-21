#!/bin/sh
set -eu
# Invoke from repository root; the archived review image must already exist.
mkdir -p artifacts/refresh
rm -f artifacts/refresh/refresh.pcap artifacts/refresh/summary.json artifacts/refresh/sipp.log artifacts/refresh/sipp-messages.log
cleanup() {
  result=$?
  trap - EXIT
  docker compose -p ksip-refresh -f lab/refresh/compose.yml logs --no-color > artifacts/refresh/containers.log 2>&1 || true
  docker compose -p ksip-refresh -f lab/refresh/compose.yml down --volumes >> artifacts/refresh/containers.log 2>&1 || true
  exit "$result"
}
trap cleanup EXIT
docker compose -p ksip-refresh -f lab/refresh/compose.yml up --build --abort-on-container-exit --exit-code-from probe
