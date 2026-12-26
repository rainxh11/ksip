#!/bin/sh
# Sustained, low-rate calls through the supplied release. The caller sets the deadline.
set -eu
: "${KSIP_LAB_OUTPUT:?absolute empty output directory required}"
: "${KSIP_LAB_SERVER_IMAGE:?prebuilt server image required}"
: "${COMPOSE_PROJECT_NAME:?fresh project name required}"
case "$KSIP_LAB_OUTPUT" in /*) ;; *) echo 'Output must be absolute' >&2; exit 2;; esac
case "$COMPOSE_PROJECT_NAME" in ksip-*) ;; *) echo 'Expected a ksip- project' >&2; exit 2;; esac
case "$COMPOSE_PROJECT_NAME" in *[!a-z0-9_-]*) echo 'Invalid project name' >&2; exit 2;; esac
[ -d "$KSIP_LAB_OUTPUT" ] && [ -z "$(ls -A "$KSIP_LAB_OUTPUT")" ] || { echo 'Output must be an empty directory' >&2; exit 2; }
[ -s artifacts/proxy.wasm ] || { echo 'Missing artifacts/proxy.wasm' >&2; exit 2; }
for resource in container network volume; do
    flag=-q
    [ "$resource" != container ] || flag=-aq
    existing=$(docker "$resource" ls "$flag" --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME")
    [ -z "$existing" ] || { echo "Project collision: $COMPOSE_PROJECT_NAME" >&2; exit 2; }
done
expected=$(docker image inspect --format '{{.Id}}' "$KSIP_LAB_SERVER_IMAGE")
export KSIP_LAB_PROBE_IMAGE="ksip:$COMPOSE_PROJECT_NAME-load-probe"
[ "$KSIP_LAB_SERVER_IMAGE" != "$KSIP_LAB_PROBE_IMAGE" ] || { echo 'Server and probe tags overlap' >&2; exit 2; }
existing=$(docker image ls -q --filter "reference=$KSIP_LAB_PROBE_IMAGE")
[ -z "$existing" ] || { echo 'Probe image tag already exists' >&2; exit 2; }
export PROXY_CONFIG=proxy.toml LAB_TARGET=a
compose() { docker compose -p "$COMPOSE_PROJECT_NAME" -f deploy/lab/compose.yaml "$@"; }
cleanup() {
    rc=$?
    trap - EXIT INT TERM
    timeout -k 10 45 docker compose -p "$COMPOSE_PROJECT_NAME" -f deploy/lab/compose.yaml logs --no-color > "$KSIP_LAB_OUTPUT/services.log" 2>&1 || rc=1
    timeout -k 10 90 docker compose -p "$COMPOSE_PROJECT_NAME" -f deploy/lab/compose.yaml down -v --remove-orphans > "$KSIP_LAB_OUTPUT/cleanup.log" 2>&1 || rc=1
    if docker image inspect "$KSIP_LAB_PROBE_IMAGE" >/dev/null 2>&1; then
        docker image rm "$KSIP_LAB_PROBE_IMAGE" >> "$KSIP_LAB_OUTPUT/cleanup.log" 2>&1 || rc=1
    fi
    printf 'exit=%s\n' "$rc" > "$KSIP_LAB_OUTPUT/status"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
compose build probe-net > "$KSIP_LAB_OUTPUT/build.log" 2>&1
compose up -d --no-build --pull never asterisk-a ksip probe-net > "$KSIP_LAB_OUTPUT/start.log" 2>&1
id=$(compose ps -q ksip)
[ -n "$id" ] || { echo 'KSIP container missing' >&2; exit 1; }
docker inspect --format '{{.Image}}' "$id" > "$KSIP_LAB_OUTPUT/server-image-id"
[ "$(cat "$KSIP_LAB_OUTPUT/server-image-id")" = "$expected" ] || { echo 'Running server image differs from supplied image' >&2; exit 1; }
pbx=$(compose ps -q asterisk-a)
[ -n "$pbx" ] || exit 1
ready=0
for attempt in $(seq 1 60); do
    health=$(docker inspect --format '{{.State.Health.Status}}' "$pbx")
    if [ "$health" = healthy ]; then ready=1; break; fi
    [ "$health" != unhealthy ] || break
    sleep 1
done
[ "$ready" -eq 1 ] || { echo 'Asterisk A did not become healthy' >&2; exit 1; }
compose exec -T asterisk-a asterisk -rx 'core show channels count' > "$KSIP_LAB_OUTPUT/channels-before.log"
grep -qx '0 active calls' "$KSIP_LAB_OUTPUT/channels-before.log"
grep -qx '0 active channels' "$KSIP_LAB_OUTPUT/channels-before.log"
before=$(awk '/^[0-9]+ calls processed$/ {print $1}' "$KSIP_LAB_OUTPUT/channels-before.log")
case "$before" in ''|*[!0-9]*) echo 'Missing Asterisk processed count' >&2; exit 1;; esac
for batch in 1 2 3; do
    docker stats --no-stream "$id" "$pbx" > "$KSIP_LAB_OUTPUT/resources-before-$batch.log"
    compose run --rm --no-deps --entrypoint python3 \
        -v "$PWD/deploy/lab/load-probe.py:/lab/load-probe.py:ro" \
        test-runner /lab/load-probe.py "$batch" > "$KSIP_LAB_OUTPUT/batch-$batch.log" 2>&1 || {
        cat "$KSIP_LAB_OUTPUT/batch-$batch.log" >&2; exit 1;
    }
    docker stats --no-stream "$id" "$pbx" > "$KSIP_LAB_OUTPUT/resources-after-$batch.log"
done
compose exec -T asterisk-a asterisk -rx 'core show channels count' > "$KSIP_LAB_OUTPUT/channels-after.log"
grep -qx '0 active calls' "$KSIP_LAB_OUTPUT/channels-after.log"
grep -qx '0 active channels' "$KSIP_LAB_OUTPUT/channels-after.log"
after=$(awk '/^[0-9]+ calls processed$/ {print $1}' "$KSIP_LAB_OUTPUT/channels-after.log")
case "$after" in ''|*[!0-9]*) echo 'Missing Asterisk processed count' >&2; exit 1;; esac
[ "$((after - before))" -eq 180 ] || { echo "Asterisk processed $((after - before)) calls; expected 180" >&2; exit 1; }
printf 'sent=180 completed=180 failed=0 asterisk_processed=%s\n' "$((after - before))" | tee "$KSIP_LAB_OUTPUT/summary.txt"
