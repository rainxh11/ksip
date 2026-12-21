#!/bin/sh
set -eu
mkdir -p artifacts/recovery
: > artifacts/recovery/steps.log
compose="docker compose -p ksip-recovery-lab -f lab/recovery/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/recovery/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
probe() {
  if $compose run --rm --no-deps probe "$@" > artifacts/recovery/step.tmp 2>&1; then
    cat artifacts/recovery/step.tmp | tee -a artifacts/recovery/steps.log
  else
    cat artifacts/recovery/step.tmp | tee -a artifacts/recovery/steps.log
    return 1
  fi
}
wait_log() {
  pattern=$1
  limit=${2:-80}
  i=0
  while [ "$i" -lt "$limit" ]; do
    if $compose logs --no-color ksip 2>&1 | grep -Eq "$pattern"; then return 0; fi
    sleep .25
    i=$((i + 1))
  done
  printf 'missing server log: %s\n' "$pattern" >&2
  return 1
}
activate() {
  mode=$1
  generation=$2
  $compose exec -T signer python3 /fixtures/sign.py "$mode"
  $compose kill -s HUP ksip
  wait_log "Routing generation activated.*generation[=: ]+$generation([^0-9]|$)"
}
$compose up -d --build ksip upstream capture
$compose build probe untrusted
server_id=$($compose ps -q ksip)
test -n "$server_id"
server_started=$(docker inspect --format '{{.State.StartedAt}}' "$server_id")
probe health
# Initial candidate is signed without fallback authorization.
$compose kill -s HUP ksip
wait_log 'Routing generation activated.*generation[=: ]+2([^0-9]|$)'
probe deny no-fallback 500
if $compose run --rm --no-deps untrusted unauthorized > artifacts/recovery/step.tmp 2>&1; then
  cat artifacts/recovery/step.tmp | tee -a artifacts/recovery/steps.log
else
  cat artifacts/recovery/step.tmp | tee -a artifacts/recovery/steps.log
  exit 1
fi
activate deny 3
probe deny deliberate-deny 403
# Four generations include pinned bootstrap; drain generation 2 before
# starting the fallback call, so capacity cannot force a wait during that call.
wait_log 'Routing generation retired.*generation[=: ]+2([^0-9]|$)' 180
activate fallback 4
probe begin active
wait_log 'Routing fallback started'
# Reload after the upstream effect, then retransmit and complete the old dialog.
activate post-swap 5
probe pinned
probe finish active
upstream_id=$($compose ps -aq upstream)
test -n "$upstream_id"
test "$(timeout 10s docker wait "$upstream_id")" = 0
probe capture
fallback_count=$($compose logs --no-color ksip 2>&1 | grep -c 'Routing fallback started' || true)
test "$fallback_count" -eq 1
test "$(docker inspect --format '{{.State.StartedAt}}' "$server_id")" = "$server_started"
printf '%s\n' 'PASS explicit fallback authorization, policy denial, pinned transaction and single upstream branch' | tee -a artifacts/recovery/steps.log
