#!/bin/sh
set -eu

# Invoke from the repository root on a Linux Docker host. Image selection never
# retags a release candidate or rewrites another lab's server image.
project=${KSIP_MEDIA_RELOAD_PROJECT:-ksip-media-reload-lab}
mkdir -p artifacts/media-reload
artifact_dir=$(mktemp -d "artifacts/media-reload/run-XXXXXXXXXX")
export KSIP_MEDIA_RELOAD_ARTIFACTS="$PWD/$artifact_dir"
recovery=${KSIP_MEDIA_RELOAD_RECOVERY:-0}
compose() {
  case "$recovery" in
    0) ;;
    1) set -- -f lab/media-reload/recovery.yml "$@" ;;
    *) echo 'KSIP_MEDIA_RELOAD_RECOVERY must be 0 or 1' >&2; return 2 ;;
  esac
  docker compose -p "$project" -f lab/media-reload/compose.yml "$@"
}
compose config -q
label="label=com.docker.compose.project=$project"
existing=$(docker ps -aq --filter "$label"; docker volume ls -q --filter "$label"; docker network ls -q --filter "$label")
if [ -n "$existing" ]; then
  printf 'Project %s already exists. Select an unused KSIP_MEDIA_RELOAD_PROJECT.\n' "$project" >&2
  exit 1
fi
# Only the fresh synthetic capture directory is shared with the probe.
chmod 1777 "$artifact_dir"
printf 'Evidence: %s\n' "$artifact_dir"
: > "$artifact_dir/steps.log"
probe_id=
server_id=

cleanup() {
  status=$?
  trap - EXIT INT TERM
  compose logs --no-color > "$artifact_dir/containers.log" 2>&1 || true
  if [ -n "$probe_id" ]; then
    docker logs "$probe_id" > "$artifact_dir/probe.log" 2>&1 || true
  fi
  compose exec -T asterisk asterisk -rx 'core show channels' \
    > "$artifact_dir/final-channels.log" 2>&1 || true
  if [ -n "$probe_id" ]; then
    docker rm -f "$probe_id" >/dev/null 2>&1 || true
  fi
  compose down --volumes --remove-orphans --timeout 5 || true
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_file() {
  name=$1
  deadline=$(($(date +%s) + 30))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if [ -s "$artifact_dir/probe-failed.json" ]; then
      cat "$artifact_dir/probe-failed.json" >&2
      return 1
    fi
    if [ -s "$artifact_dir/$name.json" ]; then return 0; fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$probe_id")" != true ]; then
      docker logs "$probe_id" >&2 || true
      printf 'Probe exited before %s.json\n' "$name" >&2
      return 1
    fi
    sleep .1
  done
  printf 'Timed out waiting for %s.json\n' "$name" >&2
  return 1
}

wait_audit() {
  phase=$1
  pattern=$2
  seconds=$3
  expected_count=${4:-1}
  deadline=$(($(date +%s) + seconds))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    compose logs --no-color ksip > "$artifact_dir/ksip-current.log" 2>&1
    if grep -E "$pattern" "$artifact_dir/ksip-current.log" > "$artifact_dir/$phase-audit.next"; then
      if [ "$(wc -l < "$artifact_dir/$phase-audit.next")" -ge "$expected_count" ]; then
        tail -n 1 "$artifact_dir/$phase-audit.next" > "$artifact_dir/$phase-audit.log"
        return 0
      fi
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$server_id")" != true ]; then
      cat "$artifact_dir/ksip-current.log" >&2
      return 1
    fi
    sleep .1
  done
  printf 'Missing server audit: %s\n' "$pattern" >&2
  return 1
}

assert_old_still_pinned() {
  compose logs --no-color ksip > "$artifact_dir/ksip-current.log" 2>&1
  if grep -Eq 'Routing generation retired.*generation[=: ]+1([^0-9]|$)' "$artifact_dir/ksip-current.log"; then
    printf '%s\n' 'generation 1 retired while its proven media dialog was active' >&2
    return 1
  fi
}

if [ "${KSIP_MEDIA_RELOAD_SKIP_BUILD:-0}" != 1 ]; then
  compose build signer rtpengine asterisk probe
fi
# --pull never allows the same lab to run with pinned, prebuilt offline tools.
compose up -d --no-build --pull never signer rtpengine asterisk capture-relay capture-sip ksip
server_id=$(compose ps -q ksip)
test -n "$server_id"
server_started=$(docker inspect --format '{{.State.StartedAt}}' "$server_id")
if [ "$recovery" = 1 ]; then
  wait_audit recovery 'Media recovery journal opened.*retained=0([^0-9]|$)' 15
fi
compose exec -T signer python3 /lab/control.py initial
compose run --rm --no-deps --pull never --entrypoint python3 probe /base-media/ng_smoke.py \
  > "$artifact_dir/ng-smoke.log" 2>&1
probe_id=$(compose run -d --no-deps --pull never --name "$project-probe" probe)
test -n "$probe_id"

wait_file active-call
assert_old_still_pinned
compose kill -s HUP ksip
wait_audit denial 'Routing generation activated.*generation[=: ]+2([^0-9]|$)' 20
assert_old_still_pinned
compose exec -T signer python3 /lab/control.py marker denial 2
wait_file denial-checked
assert_old_still_pinned

# The invalid bytes have a matching digest and authentic operator signature.
# Their failure exercises staged component validation, leaving active deny v2.
prior_rejections=$(compose logs --no-color ksip 2>&1 | grep -c 'Routing generation rejected' || true)
compose exec -T signer python3 /lab/sign.py invalid
compose kill -s HUP ksip
wait_audit rejection 'Routing generation rejected' 20 "$((prior_rejections + 1))"
assert_old_still_pinned
compose exec -T signer python3 /lab/control.py marker rejection 2
wait_file rejection-checked
assert_old_still_pinned

compose exec -T signer python3 /lab/sign.py rollback
compose kill -s HUP ksip
wait_audit rollback 'Routing generation activated.*generation[=: ]+3([^0-9]|$)' 20
assert_old_still_pinned
compose exec -T signer python3 /lab/control.py marker rollback 3
# Generation 2 owns only rejected calls. It must retire before the
# older, still-active dialog is allowed to hang up.
wait_audit retirement-2 'Routing generation retired.*generation[=: ]+2([^0-9]|$)' 75
assert_old_still_pinned
compose exec -T signer python3 /lab/control.py marker retirement-2 3
wait_file old-call-ended
probe_exit=$(timeout 30s docker wait "$probe_id")
docker logs "$probe_id" > "$artifact_dir/probe.log" 2>&1
cat "$artifact_dir/probe.log" | tee -a "$artifact_dir/steps.log"
test "$probe_exit" = 0

# Native transaction retention can hold old routing code for at least 32s.
# Both old generations must eventually retire after the media/dialog teardown.
wait_audit retirement-1 'Routing generation retired.*generation[=: ]+1([^0-9]|$)' 75
test "$(docker inspect --format '{{.State.StartedAt}}' "$server_id")" = "$server_started"
test "$(docker inspect --format '{{.RestartCount}}' "$server_id")" = 0
if [ "$recovery" = 1 ]; then
  docker logs "$server_id" > "$artifact_dir/recovery-server.log" 2>&1
  if grep -q 'Media recovery journal failed' "$artifact_dir/recovery-server.log"; then exit 1; fi
  docker exec "$server_id" test -s /var/lib/ksip/media/relay-recovery.json
fi
compose exec -T asterisk asterisk -rx 'core show channels' > "$artifact_dir/final-channels.log"
grep -Eq '^0 active channels[[:space:]]*$' "$artifact_dir/final-channels.log"
printf '%s\n' 'PASS real media across signed deny activation, invalid rejection, rollback and generation drain without server restart' \
  | tee -a "$artifact_dir/steps.log"
