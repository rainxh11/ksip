#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
: "${KSIP_MEDIA_FORK_SERVER_IMAGE:?set the fork-enabled server image}"
: "${KSIP_MEDIA_FORK_COMPONENT:?set the absolute path to the validated proxy-lab component}"
[ -f "$KSIP_MEDIA_FORK_COMPONENT" ] || { echo 'component file missing' >&2; exit 2; }
for image in "$KSIP_MEDIA_FORK_SERVER_IMAGE" ksip-dev:0.2.2 ksip-p1-sip-relay:mr26.1.1.9; do
  docker image inspect "$image" >/dev/null
done
# A Docker CLI wrapper often has PID 1. Avoid sharing a project across runs.
suffix=$(cat /proc/sys/kernel/random/uuid)
project="ksip-media-fork-$suffix"
compose() { docker compose -p "$project" -f "$root/lab/media-fork/compose.yml" "$@"; }
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if ! compose down --remove-orphans; then
    echo "cleanup failed for $project" >&2
    result=1
  fi
  exit "$result"
}
compose config -q
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
compose up --no-build --pull never --abort-on-container-exit --exit-code-from probe --attach probe
