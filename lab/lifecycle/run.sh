#!/bin/sh
set -eu
mkdir -p artifacts/lifecycle
: > artifacts/lifecycle/steps.log
compose="docker compose -p ksip-lifecycle-lab -f lab/lifecycle/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/lifecycle/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM

probe() {
  if $compose run --rm --no-deps probe "$@" > artifacts/lifecycle/step.tmp 2>&1; then
    cat artifacts/lifecycle/step.tmp | tee -a artifacts/lifecycle/steps.log
  else
    cat artifacts/lifecycle/step.tmp | tee -a artifacts/lifecycle/steps.log
    return 1
  fi
}

wait_log() {
  pattern=$1
  limit=$2
  i=0
  while [ "$i" -lt "$limit" ]; do
    if $compose logs --no-color ksip 2>&1 | grep -Eq "$pattern"; then return 0; fi
    sleep .25
    i=$((i + 1))
  done
  printf 'missing server log: %s\n' "$pattern" >&2
  return 1
}

wait_rejections() {
  expected=$1
  i=0
  while [ "$i" -lt 80 ]; do
    count=$($compose logs --no-color ksip 2>&1 | grep -c 'Routing generation rejected' || true)
    if [ "$count" -ge "$expected" ]; then return 0; fi
    sleep .25
    i=$((i + 1))
  done
  printf 'missing rejection %s\n' "$expected" >&2
  return 1
}

$compose up -d --build ksip upstream capture
$compose build probe
server_id=$($compose ps -q ksip)
test -n "$server_id"
server_started=$(docker inspect --format '{{.State.StartedAt}}' "$server_id")
probe health
probe stateless-silent
call_started=$(date +%s)
probe begin active

# Initial candidate was signed by the separate signer before startup.
$compose kill -s HUP ksip
wait_log 'Routing generation activated.*generation[=: ]+2' 80
probe health
probe stateless-silent
probe deny denied-v2
probe pinned
probe finish active

$compose exec -T signer python3 /fixtures/sign.py unsigned
$compose kill -s HUP ksip
wait_rejections 1
probe deny denied-unsigned

$compose exec -T signer python3 /fixtures/sign.py stale
$compose kill -s HUP ksip
wait_rejections 2
probe deny denied-stale

$compose exec -T signer python3 /fixtures/sign.py rollback
$compose kill -s HUP ksip
wait_log 'Routing generation activated.*generation[=: ]+3' 80
probe begin rollback
probe finish rollback
upstream_id=$($compose ps -aq upstream)
test -n "$upstream_id"
test "$(timeout 10s docker wait "$upstream_id")" = 0
probe capture

# INVITE transaction retention is 32s; old generations may not retire before it.
elapsed=$(($(date +%s) - call_started))
if [ "$elapsed" -lt 32 ] && $compose logs --no-color ksip 2>&1 | grep -Eq 'Routing generation retired.*generation[=: ]+1([^0-9]|$)'; then
  printf '%s\n' 'generation 1 retired before transaction retention elapsed' >&2
  exit 1
fi
wait_log 'Routing generation retired.*generation[=: ]+1([^0-9]|$)' 180
test "$(($(date +%s) - call_started))" -ge 32
test "$(docker inspect --format '{{.State.StartedAt}}' "$server_id")" = "$server_started"
printf '%s\n' 'PASS signed activation, pinned dialog, rejection, rollback, capture and old-generation drain' | tee -a artifacts/lifecycle/steps.log
