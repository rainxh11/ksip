#!/bin/sh
# Opt-in single-call integration lab. Images/components must be built separately.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
: "${KSIP_MEDIA_BROWSER_SERVER_IMAGE:?set separately built KSIP opt-in image}"
: "${KSIP_MEDIA_BROWSER_COMPONENT:?set absolute path to validated proxy component}"
probe_image=${KSIP_MEDIA_BROWSER_PROBE_IMAGE:-ksip-browser-gate-5788723-probe:latest}
[ -f "$KSIP_MEDIA_BROWSER_COMPONENT" ] || { echo 'component file missing' >&2; exit 2; }
for image in "$KSIP_MEDIA_BROWSER_SERVER_IMAGE" "$probe_image" ksip-dev:0.2.2 ksip-p1-sip-relay:mr26.1.1.9; do
  docker image inspect "$image" >/dev/null
 done
project="ksip-media-browser-$$"
cleanup() { docker compose -p "$project" -f "$root/lab/media-browser/compose.yml" down --remove-orphans >/dev/null 2>&1 || :; }
trap cleanup EXIT INT TERM
docker compose -p "$project" -f "$root/lab/media-browser/compose.yml" config -q
if docker compose -p "$project" -f "$root/lab/media-browser/compose.yml" up --no-build --pull never --abort-on-container-exit --exit-code-from browser --attach browser --attach ngtap; then
  :
else
  echo 'Browser/media gate failed; consult sanitized fixed error classification above.' >&2
  exit 1
fi