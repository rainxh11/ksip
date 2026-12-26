#!/bin/sh
set -eu
umask 007
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
host_root=${KSIP_MEDIA_RESTART_HOST_ROOT:-$root}
KSIP_MEDIA_RESTART_SERVER_IMAGE=${KSIP_MEDIA_RESTART_SERVER_IMAGE:-ksip:restart-fb099e3}
component=${KSIP_MEDIA_RESTART_COMPONENT:-$root/artifacts/proxy.wasm}
if [ "$root" = "$host_root" ]; then
  KSIP_MEDIA_RESTART_HOST_COMPONENT=${KSIP_MEDIA_RESTART_HOST_COMPONENT:-$component}
elif [ -n "${KSIP_MEDIA_RESTART_COMPONENT:-}" ]; then
  : "${KSIP_MEDIA_RESTART_HOST_COMPONENT:?Set the daemon-visible component for this custom path}"
else
  KSIP_MEDIA_RESTART_HOST_COMPONENT=${KSIP_MEDIA_RESTART_HOST_COMPONENT:-$host_root/artifacts/proxy.wasm}
fi
KSIP_MEDIA_RESTART_SOURCE=$host_root/lab/media-restart
KSIP_MEDIA_RESTART_BASE_FAULT=$host_root/lab/media-fault
KSIP_MEDIA_RESTART_UID=$(id -u)
KSIP_MEDIA_RESTART_GID=$(id -g)
export KSIP_MEDIA_RESTART_SERVER_IMAGE KSIP_MEDIA_RESTART_HOST_COMPONENT
export KSIP_MEDIA_RESTART_SOURCE KSIP_MEDIA_RESTART_BASE_FAULT
export KSIP_MEDIA_RESTART_UID KSIP_MEDIA_RESTART_GID
[ -f "$component" ] || { printf '%s\n' 'validated proxy component missing' >&2; exit 2; }
for image in "$KSIP_MEDIA_RESTART_SERVER_IMAGE" ksip-dev:0.2.2 ksip-rtpengine:mr26.1.1.9; do
  docker image inspect "$image" >/dev/null
done
mkdir -p "$root/artifacts/media-restart"
artifact_dir=$(mktemp -d "$root/artifacts/media-restart/run-XXXXXXXXXX")
chmod 0770 "$artifact_dir"
run_name=$(basename "$artifact_dir")
KSIP_MEDIA_RESTART_ARTIFACTS=$host_root/artifacts/media-restart/$run_name
export KSIP_MEDIA_RESTART_ARTIFACTS
project="ksip-media-restart-$(printf '%s' "$run_name" | tr '[:upper:]' '[:lower:]')"
compose() {
  docker compose -p "$project" -f "$root/lab/media-restart/compose.yml" "$@"
}
compose config -q
label="label=com.docker.compose.project=$project"
existing=$(docker ps -aq --filter "$label"; docker volume ls -q --filter "$label"; docker network ls -q --filter "$label")
if [ -n "$existing" ]; then
  printf 'Project %s already exists; refusing to modify its state.\n' "$project" >&2
  exit 1
fi
printf 'Evidence: %s\n' "$artifact_dir"
server_id=
probe_id=
cleanup() {
  status=$?
  trap - EXIT INT TERM
  compose logs --no-color > "$artifact_dir/containers.log" 2>&1 || true
  if [ -n "$server_id" ]; then
    docker inspect --format '{{json .State}}' "$server_id" > "$artifact_dir/server-final-state.json" 2>&1 || true
  fi
  compose down --volumes --remove-orphans --timeout 5 > "$artifact_dir/cleanup.log" 2>&1 || true
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_file() {
  name=$1
  deadline=$(($(date +%s) + 35))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if [ -s "$artifact_dir/probe-failed.json" ]; then
      cat "$artifact_dir/probe-failed.json" >&2
      return 1
    fi
    if [ -s "$artifact_dir/$name.json" ]; then return 0; fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$probe_id")" != true ]; then
      docker logs "$probe_id" >&2 || true
      printf 'Probe stopped before %s.json\n' "$name" >&2
      return 1
    fi
    sleep .1
  done
  printf 'Timed out waiting for %s.json\n' "$name" >&2
  return 1
}

assert_survivors() {
  test "$(compose ps -q relay)" = "$relay_id"
  test "$(compose ps -q peer)" = "$peer_id"
  test "$(compose ps -aq probe)" = "$probe_id"
  test "$(docker inspect --format '{{.State.StartedAt}}' "$relay_id")" = "$relay_started"
  test "$(docker inspect --format '{{.State.StartedAt}}' "$peer_id")" = "$peer_started"
  test "$(docker inspect --format '{{.State.StartedAt}}' "$probe_id")" = "$probe_started"
  test "$(docker inspect --format '{{.State.Running}}' "$relay_id")" = true
  test "$(docker inspect --format '{{.State.Running}}' "$peer_id")" = true
}

assert_journal_healthy() {
  docker logs "$server_id" > "$artifact_dir/server-all.log" 2>&1
  if grep -q 'Media recovery journal failed' "$artifact_dir/server-all.log"; then
    cat "$artifact_dir/server-all.log" >&2
    return 1
  fi
}

wait_startup() {
  started_at=$1
  retained=$2
  log_name=$3
  deadline=$(($(date +%s) + 25))
  while :; do
    docker logs --since "$started_at" "$server_id" > "$artifact_dir/$log_name.log" 2>&1
    if grep -q 'Media recovery journal failed' "$artifact_dir/$log_name.log"; then
      cat "$artifact_dir/$log_name.log" >&2
      return 1
    fi
    if grep -q 'UDP listener started' "$artifact_dir/$log_name.log" \
      && grep -Eq "Media recovery journal opened.*retained[=: ]+$retained([^0-9]|$)" "$artifact_dir/$log_name.log"; then
      return 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ] || [ "$(docker inspect --format '{{.State.Running}}' "$server_id")" != true ]; then
      cat "$artifact_dir/$log_name.log" >&2
      printf 'native UDP/journal startup missing expected retained=%s\n' "$retained" >&2
      return 1
    fi
    sleep .1
  done
}

# All images and current sources are already available; no build or pull occurs.
compose up -d --no-build --pull never
server_id=$(compose ps -q ksip)
relay_id=$(compose ps -q relay)
peer_id=$(compose ps -q peer)
probe_id=$(compose ps -q probe)
test -n "$server_id" && test -n "$relay_id" && test -n "$peer_id" && test -n "$probe_id"
server_started=$(docker inspect --format '{{.State.StartedAt}}' "$server_id")
relay_started=$(docker inspect --format '{{.State.StartedAt}}' "$relay_id")
peer_started=$(docker inspect --format '{{.State.StartedAt}}' "$peer_id")
probe_started=$(docker inspect --format '{{.State.StartedAt}}' "$probe_id")
test "$(docker exec --user 10001:10001 "$server_id" stat -c '%u:%g:%a' /var/lib/ksip/media)" = '10001:10001:700'
wait_startup "$server_started" 0 server-initial
wait_file active-call
assert_survivors
assert_journal_healthy
docker inspect --format '{{json .State}}' "$server_id" > "$artifact_dir/server-before-crash.json"
docker kill --signal KILL "$server_id" >/dev/null
crash_exit=$(timeout 10s docker wait "$server_id")
test "$crash_exit" = 137
test "$(docker inspect --format '{{.State.OOMKilled}}' "$server_id")" = false
docker inspect --format '{{json .State}}' "$server_id" > "$artifact_dir/server-crashed.json"
assert_survivors
test "$(docker inspect --format '{{.State.Running}}' "$probe_id")" = true
docker start "$server_id" >/dev/null
test "$(compose ps -q ksip)" = "$server_id"
new_started=$(docker inspect --format '{{.State.StartedAt}}' "$server_id")
test "$new_started" != "$server_started"

wait_startup "$new_started" 1 server-restarted
test "$(docker exec --user 10001:10001 "$server_id" stat -c '%u:%g:%a' /var/lib/ksip/media)" = '10001:10001:700'
assert_survivors
test "$(docker inspect --format '{{.State.Running}}' "$probe_id")" = true
# Values below are Docker IDs, RFC3339 timestamps and fixed numeric literals.
printf '{"server_id":"%s","old_started_at":"%s","new_started_at":"%s","relay_id":"%s","relay_started_at":"%s","peer_id":"%s","peer_started_at":"%s","probe_id":"%s","probe_started_at":"%s","crash_exit_code":137,"signal":"SIGKILL","recovery_uid":10001,"recovery_mode":"0700","journal_retained_before":0,"journal_retained_after":1,"marker_epoch_seconds":%s}\n' \
  "$server_id" "$server_started" "$new_started" "$relay_id" "$relay_started" \
  "$peer_id" "$peer_started" "$probe_id" "$probe_started" "$(date +%s)" > "$artifact_dir/restarted.next"
mv "$artifact_dir/restarted.next" "$artifact_dir/restarted.json"
probe_exit=$(timeout 90s docker wait "$probe_id")
docker logs "$probe_id" > "$artifact_dir/probe.log" 2>&1
cat "$artifact_dir/probe.log"
test "$probe_exit" = 0
assert_survivors
test "$(docker inspect --format '{{.State.StartedAt}}' "$server_id")" = "$new_started"
test "$(docker inspect --format '{{.State.Running}}' "$server_id")" = true
assert_journal_healthy
# The successful calls have ended. Prove that the empty snapshot, not only
# the in-memory cleanup, survived a fresh process on the same volume.
docker stop --timeout 10 "$server_id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$server_id")" = 0
docker start "$server_id" >/dev/null
clean_started=$(docker inspect --format '{{.State.StartedAt}}' "$server_id")
test "$clean_started" != "$new_started"
wait_startup "$clean_started" 0 server-clean-reopen
assert_survivors
assert_journal_healthy
printf '%s\n' 'PASS real SIGKILL restart with durable media ownership and surviving relay, peer and probe' \
  'PASS clean restart reopened the same volume with zero retained reservations' \
  > "$artifact_dir/runner-result.log"
cat "$artifact_dir/runner-result.log"
