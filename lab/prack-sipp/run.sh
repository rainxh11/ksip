#!/bin/sh
set -eu
umask 007
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
host_root=${KSIP_PRACK_HOST_ROOT:-$root}
KSIP_PRACK_SERVER_IMAGE=${KSIP_PRACK_SERVER_IMAGE:-ksip:lab}
KSIP_PRACK_ASTERISK_IMAGE=${KSIP_PRACK_ASTERISK_IMAGE:-ksip-media-asterisk:20.22.0}
KSIP_PRACK_SIPP_IMAGE=${KSIP_PRACK_SIPP_IMAGE:-ksip-prack-sipp:3.7.3}
component=${KSIP_PRACK_COMPONENT:-$root/artifacts/proxy.wasm}
if [ "$root" = "$host_root" ]; then
  KSIP_PRACK_HOST_COMPONENT=${KSIP_PRACK_HOST_COMPONENT:-$component}
elif [ -n "${KSIP_PRACK_COMPONENT:-}" ]; then
  : "${KSIP_PRACK_HOST_COMPONENT:?Set the daemon-visible component for this custom path}"
else
  KSIP_PRACK_HOST_COMPONENT=${KSIP_PRACK_HOST_COMPONENT:-$host_root/artifacts/proxy.wasm}
fi
KSIP_PRACK_SOURCE=$host_root/lab/prack
KSIP_PRACK_BASE_ASTERISK=$host_root/lab/asterisk
KSIP_PRACK_BASE_FAULT=$host_root/lab/media-fault
KSIP_PRACK_UID=$(id -u)
KSIP_PRACK_GID=$(id -g)
export KSIP_PRACK_SERVER_IMAGE KSIP_PRACK_ASTERISK_IMAGE KSIP_PRACK_SIPP_IMAGE
export KSIP_PRACK_HOST_COMPONENT KSIP_PRACK_SOURCE KSIP_PRACK_BASE_ASTERISK
export KSIP_PRACK_BASE_FAULT KSIP_PRACK_UID KSIP_PRACK_GID
[ -f "$component" ] || { printf '%s\n' 'validated stock proxy component missing' >&2; exit 2; }
for image in "$KSIP_PRACK_SERVER_IMAGE" "$KSIP_PRACK_ASTERISK_IMAGE" "$KSIP_PRACK_SIPP_IMAGE" ksip-dev:0.2.2; do
  docker image inspect "$image" >/dev/null
done
mkdir -p "$root/artifacts/prack-sipp"
artifact_dir=$(mktemp -d "$root/artifacts/prack-sipp/run-XXXXXXXXXX")
chmod 0770 "$artifact_dir"
run_name=$(basename "$artifact_dir")
KSIP_PRACK_ARTIFACTS=$host_root/artifacts/prack-sipp/$run_name
export KSIP_PRACK_ARTIFACTS
project="ksip-prack-sipp-$(printf '%s' "$run_name" | tr '[:upper:]' '[:lower:]')"
compose() {
  timeout 75s docker compose -p "$project" -f "$root/lab/prack/compose.yml" \
    -f "$root/lab/prack-sipp/compose.yml" "$@"
}
compose config -q
label="label=com.docker.compose.project=$project"
existing=$(docker ps -aq --filter "$label"; docker volume ls -q --filter "$label"; docker network ls -q --filter "$label")
if [ -n "$existing" ]; then
  printf 'Project %s already exists; refusing to modify it.\n' "$project" >&2
  exit 1
fi
printf 'Evidence: %s\n' "$artifact_dir"
cleanup() {
  status=$?
  trap - EXIT INT TERM
  compose logs --no-color > "$artifact_dir/containers.log" 2>&1 || true
  compose exec -T asterisk asterisk -rx 'core show channels count' > "$artifact_dir/final-channels.log" 2>&1 || true
  compose down --volumes --remove-orphans --timeout 5 > "$artifact_dir/cleanup.log" 2>&1 || true
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# The Python base probe shares the exact trusted source IP and must stay stopped.
compose up -d --no-build --pull never --wait --wait-timeout 60 asterisk ksip capture
compose exec -T asterisk asterisk -rx 'core show version' > "$artifact_dir/asterisk-version.log"
grep -q 'Asterisk 20.22.0' "$artifact_dir/asterisk-version.log"
compose exec -T asterisk asterisk -rx 'pjsip show endpoint ksip' > "$artifact_dir/endpoint.log"
grep -Eq '100rel[[:space:]]*:[[:space:]]*required' "$artifact_dir/endpoint.log"
compose exec -T asterisk asterisk -rx 'core show channels count' > "$artifact_dir/initial-channels.log"
grep -Eq '^0 active channels[[:space:]]*$' "$artifact_dir/initial-channels.log"
compose run --rm --no-deps sipp > "$artifact_dir/probe.log" 2>&1 || {
  status=$?
  cat "$artifact_dir/probe.log"
  exit "$status"
}
cat "$artifact_dir/probe.log"
compose exec -T asterisk asterisk -rx 'core show channels count' > "$artifact_dir/final-channels.log"
grep -Eq '^0 active channels[[:space:]]*$' "$artifact_dir/final-channels.log"
printf '%s\n' 'PASS 8/8 simultaneous real SIPp reliable180/PRACK/200/ACK/BYE dialogs; zero orphan channels' \
  > "$artifact_dir/runner-result.log"
cat "$artifact_dir/runner-result.log"
