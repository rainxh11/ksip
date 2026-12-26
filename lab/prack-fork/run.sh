#!/bin/sh
set -eu
umask 007
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
host_root=${KSIP_PRACK_FORK_HOST_ROOT:-$root}
KSIP_PRACK_FORK_SERVER_IMAGE=${KSIP_PRACK_FORK_SERVER_IMAGE:-ksip:lab}
KSIP_PRACK_FORK_WINNER=${KSIP_PRACK_FORK_WINNER:-A}
case "$KSIP_PRACK_FORK_WINNER" in
  A) KSIP_PRACK_FORK_A_DIALPLAN=extensions-winner.conf; KSIP_PRACK_FORK_B_DIALPLAN=extensions-loser.conf ;;
  B) KSIP_PRACK_FORK_A_DIALPLAN=extensions-loser.conf; KSIP_PRACK_FORK_B_DIALPLAN=extensions-winner.conf ;;
  *) printf '%s\n' 'KSIP_PRACK_FORK_WINNER must be A or B' >&2; exit 2 ;;
esac
component=${KSIP_PRACK_FORK_COMPONENT:-$root/artifacts/proxy.wasm}
if [ "$root" = "$host_root" ]; then
  KSIP_PRACK_FORK_HOST_COMPONENT=${KSIP_PRACK_FORK_HOST_COMPONENT:-$component}
elif [ -n "${KSIP_PRACK_FORK_COMPONENT:-}" ]; then
  : "${KSIP_PRACK_FORK_HOST_COMPONENT:?Set the daemon-visible component for this custom path}"
else
  KSIP_PRACK_FORK_HOST_COMPONENT=${KSIP_PRACK_FORK_HOST_COMPONENT:-$host_root/artifacts/proxy.wasm}
fi
KSIP_PRACK_FORK_SOURCE=$host_root/lab/prack-fork
KSIP_PRACK_FORK_BASE_FAULT=$host_root/lab/media-fault
KSIP_PRACK_FORK_BASE_ASTERISK=$host_root/lab/asterisk
KSIP_PRACK_FORK_UID=$(id -u)
KSIP_PRACK_FORK_GID=$(id -g)
export KSIP_PRACK_FORK_SERVER_IMAGE KSIP_PRACK_FORK_WINNER KSIP_PRACK_FORK_HOST_COMPONENT
export KSIP_PRACK_FORK_A_DIALPLAN KSIP_PRACK_FORK_B_DIALPLAN
export KSIP_PRACK_FORK_SOURCE KSIP_PRACK_FORK_BASE_FAULT KSIP_PRACK_FORK_BASE_ASTERISK
export KSIP_PRACK_FORK_UID KSIP_PRACK_FORK_GID
[ -f "$component" ] || { printf '%s\n' 'validated stock proxy component missing' >&2; exit 2; }
for image in "$KSIP_PRACK_FORK_SERVER_IMAGE" ksip-media-asterisk:20.22.0 ksip-dev:0.2.2; do
  docker image inspect "$image" >/dev/null
done
mkdir -p "$root/artifacts/prack-fork"
artifact_dir=$(mktemp -d "$root/artifacts/prack-fork/winner-$KSIP_PRACK_FORK_WINNER-XXXXXXXXXX")
chmod 0770 "$artifact_dir"
: > "$artifact_dir/a.pcap"
: > "$artifact_dir/b.pcap"
chmod 0660 "$artifact_dir/a.pcap" "$artifact_dir/b.pcap"
KSIP_PRACK_FORK_ARTIFACTS=$host_root/artifacts/prack-fork/$(basename "$artifact_dir")
export KSIP_PRACK_FORK_ARTIFACTS
project="ksip-prack-fork-$(basename "$artifact_dir" | tr '[:upper:]' '[:lower:]')"
compose() {
  timeout 100s docker compose -p "$project" -f "$root/lab/prack-fork/compose.yml" "$@"
}
compose config -q
label="label=com.docker.compose.project=$project"
existing=$(docker ps -aq --filter "$label"; docker volume ls -q --filter "$label"; docker network ls -q --filter "$label")
if [ -n "$existing" ]; then
  printf 'Project %s already exists; refusing to modify it.\n' "$project" >&2
  exit 1
fi
printf 'Winner: %s\nEvidence: %s\n' "$KSIP_PRACK_FORK_WINNER" "$artifact_dir"
cleanup() {
  status=$?
  trap - EXIT INT TERM
  compose logs --no-color > "$artifact_dir/containers.log" 2>&1 || true
  for side in a b; do
    compose exec -T "asterisk-$side" asterisk -rx 'core show channels' > "$artifact_dir/$side-final-channels.log" 2>&1 || true
  done
  compose down --volumes --remove-orphans --timeout 5 > "$artifact_dir/cleanup.log" 2>&1 || status=1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
compose up -d --no-build --pull never asterisk-a asterisk-b ksip capture-a capture-b probe
for side in a b; do
  compose exec -T "asterisk-$side" asterisk -rx 'core show version' > "$artifact_dir/$side-version.log"
  grep -q 'Asterisk 20.22.0' "$artifact_dir/$side-version.log"
  compose exec -T "asterisk-$side" asterisk -rx 'pjsip show endpoint ksip' > "$artifact_dir/$side-endpoint.log"
  grep -Eq '100rel[[:space:]]*:[[:space:]]*required' "$artifact_dir/$side-endpoint.log"
done
probe_id=$(compose ps -aq probe)
test -n "$probe_id"
probe_exit=$(timeout 60s docker wait "$probe_id")
docker logs "$probe_id" > "$artifact_dir/probe.log" 2>&1
cat "$artifact_dir/probe.log"
test "$probe_exit" = 0
compose stop -t 2 capture-a capture-b > "$artifact_dir/capture-stop.log" 2>&1
compose run --rm --no-deps --pull never audit > "$artifact_dir/audit.log" 2>&1 || {
  cat "$artifact_dir/audit.log"
  exit 1
}
cat "$artifact_dir/audit.log"
test -s "$artifact_dir/audit.json"
for side in a b; do
  compose exec -T "asterisk-$side" asterisk -rx 'core show channels' > "$artifact_dir/$side-final-channels.log"
  grep -Eq '^0 active channels[[:space:]]*$' "$artifact_dir/$side-final-channels.log"
done
printf 'PASS winner %s real parallel 100rel/PRACK, sibling CANCEL/487, winner ACK/BYE and both PBXs idle\n' "$KSIP_PRACK_FORK_WINNER" \
  > "$artifact_dir/runner-result.log"
cat "$artifact_dir/runner-result.log"
