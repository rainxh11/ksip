#!/bin/sh
set -eu
project=ksip-service-swap
compose=lab/service-swap/compose.yml
out=artifacts/service-swap
mkdir -p "$out"
rm -f "$out/service-count" "$out/hold-ms" "$out/service-ready" "$out/service-entered" "$out/service-release" "$out/generation-2" "$out/upstream-ready" "$out/upstream-count" "$out/probe-done" "$out/probe-ready" "$out/probe-go"
cleanup() {
  code=$?
  trap - EXIT
  docker compose -p "$project" -f "$compose" logs --no-color > "$out/containers.log" 2>&1 || true
  docker compose -p "$project" -f "$compose" down --volumes --remove-orphans >/dev/null 2>&1 || true
  exit "$code"
}
trap cleanup EXIT INT TERM
docker compose -p "$project" -f "$compose" up -d --build ksip service upstream
n=0
while [ ! -f "$out/upstream-ready" ] || [ ! -f "$out/service-ready" ]; do
  n=$((n + 1)); [ "$n" -lt 500 ] || { echo 'upstream not ready' >&2; exit 1; }; sleep .02
done
docker compose -p "$project" -f "$compose" build probe
server_id=$(docker compose -p "$project" -f "$compose" ps -q ksip)
upstream_id=$(docker compose -p "$project" -f "$compose" ps -aq upstream)
test -n "$server_id" && test -n "$upstream_id"
docker compose -p "$project" -f "$compose" up -d --no-deps probe
n=0
while [ ! -f "$out/probe-ready" ]; do
  n=$((n + 1)); [ "$n" -lt 500 ] || { echo 'probe not ready' >&2; exit 1; }; sleep .02
done
printf 'go\n' > "$out/probe-go"
n=0
while [ ! -f "$out/service-entered" ]; do
  n=$((n + 1)); [ "$n" -lt 500 ] || { echo 'service request not observed' >&2; exit 1; }; sleep .02
done
docker kill -s HUP "$server_id" >/dev/null
n=0
while ! docker logs --tail 80 "$server_id" 2>&1 | grep -Eq 'Routing generation activated.*generation[=: ]+2([^0-9]|$)'; do
  n=$((n + 1)); [ "$n" -lt 60 ] || { echo 'generation 2 not observed in time' >&2; exit 1; }; sleep .02
done
printf 'activated\n' > "$out/generation-2"
printf 'release\n' > "$out/service-release"
probe_id=$(docker compose -p "$project" -f "$compose" ps -aq probe)
test -n "$probe_id"
test "$(timeout 12s docker wait "$probe_id")" = 0
test "$(timeout 12s docker wait "$upstream_id")" = 0
test "$(cat "$out/service-count")" = 1
test "$(cat "$out/upstream-count")" = 1
printf 'held service request for %s ms\n' "$(cat "$out/hold-ms")"
printf '%s\n' 'PASS pending service pinned to old generation across activation; exactly one lookup and INVITE'
