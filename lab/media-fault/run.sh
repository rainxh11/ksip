#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
KSIP_MEDIA_FAULT_SERVER_IMAGE=${KSIP_MEDIA_FAULT_SERVER_IMAGE:-ksip:ack-85625ff}
KSIP_MEDIA_FAULT_COMPONENT=${KSIP_MEDIA_FAULT_COMPONENT:-$root/artifacts/proxy.wasm}
export KSIP_MEDIA_FAULT_SERVER_IMAGE KSIP_MEDIA_FAULT_COMPONENT
[ -f "$KSIP_MEDIA_FAULT_COMPONENT" ] || { echo 'validated proxy component missing' >&2; exit 2; }
for image in "$KSIP_MEDIA_FAULT_SERVER_IMAGE" ksip-dev:0.2.2 ksip-rtpengine:mr26.1.1.9; do
  docker image inspect "$image" >/dev/null
done
mkdir -p "$root/artifacts/media-fault"
KSIP_MEDIA_FAULT_ARTIFACTS=$(mktemp -d "$root/artifacts/media-fault/run-XXXXXXXXXX")
KSIP_MEDIA_FAULT_UID=$(id -u)
KSIP_MEDIA_FAULT_GID=$(id -g)
chmod 0770 "$KSIP_MEDIA_FAULT_ARTIFACTS"
export KSIP_MEDIA_FAULT_ARTIFACTS KSIP_MEDIA_FAULT_UID KSIP_MEDIA_FAULT_GID
project="ksip-media-fault-$(basename "$KSIP_MEDIA_FAULT_ARTIFACTS" | tr '[:upper:]' '[:lower:]')"
printf 'Evidence: %s\n' "$KSIP_MEDIA_FAULT_ARTIFACTS"
cleanup() {
  docker compose -p "$project" -f "$root/lab/media-fault/compose.yml" logs --no-color > "$KSIP_MEDIA_FAULT_ARTIFACTS/containers.log" 2>&1 || :
  docker compose -p "$project" -f "$root/lab/media-fault/compose.yml" down --remove-orphans >/dev/null 2>&1 || :
}
trap cleanup EXIT INT TERM
docker compose -p "$project" -f "$root/lab/media-fault/compose.yml" config -q
docker compose -p "$project" -f "$root/lab/media-fault/compose.yml" up --no-build --pull never --abort-on-container-exit --exit-code-from probe --attach probe
