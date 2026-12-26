#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
: "${KSIP_MEDIA_FORK_SERVER_IMAGE:?set the fork-enabled server image}"
: "${KSIP_MEDIA_FORK_COMPONENT:?set the absolute path to the validated proxy-lab component}"
[ -f "$KSIP_MEDIA_FORK_COMPONENT" ] || { echo 'component file missing' >&2; exit 2; }
for image in "$KSIP_MEDIA_FORK_SERVER_IMAGE" ksip-dev:0.2.2 ksip-p1-sip-relay:mr26.1.1.9; do
  docker image inspect "$image" >/dev/null
done
project="ksip-media-fork-$$"
cleanup() { docker compose -p "$project" -f "$root/lab/media-fork/compose.yml" down --remove-orphans >/dev/null 2>&1 || :; }
trap cleanup EXIT INT TERM
docker compose -p "$project" -f "$root/lab/media-fork/compose.yml" config -q
docker compose -p "$project" -f "$root/lab/media-fork/compose.yml" up --no-build --pull never --abort-on-container-exit --exit-code-from probe --attach probe
