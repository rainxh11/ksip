#!/bin/sh
# Sourced by the suite adapters from the repository root.
set -eu
: "${KSIP_LAB_OUTPUT:?absolute empty output directory required}"
: "${KSIP_LAB_SERVER_IMAGE:?prebuilt server image required}"
: "${COMPOSE_PROJECT_NAME:?fresh project name required}"
case "$KSIP_LAB_OUTPUT" in /*) ;; *) echo 'Output must be absolute' >&2; exit 2;; esac
case "$COMPOSE_PROJECT_NAME" in ksip-*) ;; *) echo 'Expected a ksip- project' >&2; exit 2;; esac
case "$COMPOSE_PROJECT_NAME" in *[!a-z0-9_-]*) echo 'Invalid project name' >&2; exit 2;; esac
[ -d "$KSIP_LAB_OUTPUT" ] && [ -z "$(ls -A "$KSIP_LAB_OUTPUT")" ] || { echo 'Output must be an empty directory' >&2; exit 2; }
component=artifacts/proxy.wasm
if [ "$suite" = services ]; then component=artifacts/services.wasm; fi
[ -s "$component" ] || { echo "Missing $component" >&2; exit 2; }
for resource in container network volume; do
    flag=-q
    [ "$resource" != container ] || flag=-aq
    existing=$(docker "$resource" ls "$flag" --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME")
    [ -z "$existing" ] || { echo "Project collision: $COMPOSE_PROJECT_NAME" >&2; exit 2; }
done
expected=$(docker image inspect --format '{{.Id}}' "$KSIP_LAB_SERVER_IMAGE")
probe_image="$COMPOSE_PROJECT_NAME-probe:lab"
relay_image="$COMPOSE_PROJECT_NAME-relay:lab"
pbx_image="$COMPOSE_PROJECT_NAME-pbx:lab"
tags=$probe_image
if [ "$suite" = media ]; then tags="$tags $relay_image $pbx_image"; fi
for tag in $tags; do
    found=$(docker image ls -q --filter "reference=$tag")
    [ -z "$found" ] || { echo "Existing lab image: $tag" >&2; exit 2; }
    [ "$KSIP_LAB_SERVER_IMAGE" != "$tag" ] || { echo 'Server image overlaps a lab build tag' >&2; exit 2; }
done
export probe_image relay_image pbx_image
mkdir "$KSIP_LAB_OUTPUT/evidence"
# The media probe runs as an unprivileged fixed UID.
chmod 0777 "$KSIP_LAB_OUTPUT/evidence"
compose() { docker compose -p "$COMPOSE_PROJECT_NAME" -f "$fixture" -f "$KSIP_LAB_OUTPUT/override.yml" "$@"; }
cleanup() {
    rc=$?
    trap - EXIT INT TERM
    compose logs --no-color > "$KSIP_LAB_OUTPUT/containers.log" 2>&1 || rc=1
    compose down --volumes --remove-orphans > "$KSIP_LAB_OUTPUT/cleanup.log" 2>&1 || rc=1
    for tag in $tags; do
        if docker image inspect "$tag" >/dev/null 2>&1; then
            docker image rm "$tag" >> "$KSIP_LAB_OUTPUT/cleanup.log" 2>&1 || rc=1
        fi
    done
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
verify_server() {
    id=$(compose ps -q ksip)
    [ -n "$id" ] || { echo 'KSIP container missing' >&2; return 1; }
    actual=$(docker inspect --format '{{.Image}}' "$id")
    printf '%s\n' "$actual" > "$KSIP_LAB_OUTPUT/server-image-id"
    [ "$actual" = "$expected" ] || { echo 'Running server image differs from supplied image' >&2; return 1; }
}
verify_results() {
    # Parse results inside the freshly built fixture image, without host Python.
    docker run --rm -i --network none -v "$KSIP_LAB_OUTPUT/evidence:/artifacts:ro" --entrypoint python3 "$probe_image" - "$suite" <<'PY'
import json, sys
from pathlib import Path
p = Path('/artifacts')
required = {
    'media': {'capture-ready', 'readiness', 'sipp-answer', 'sipp-reject', 'sipp-cancel', 'bidirectional-rtp-and-retransmit', 'rejected-refresh-downstream-isolation', 'capture-and-ng-lifecycle'},
    'fault': {'ready', 'retransmit', 'cancel', 'race', 'timeout'},
    'services': {'ready', 'allow-100', 'allow-101', 'allow-102', 'deny-103', 'deny-104',
                 'deny-105', 'pending-cancel-106-and-options', 'timeout-107',
                 'service-error-108', 'malformed-proposal-109', 'service-and-signaling-evidence'},
}[sys.argv[1]]
files = {'media': ('junit.xml', 'capture-summary.json', 'relay.pcap', 'asterisk.pcap'),
         'fault': ('junit.xml', 'upstream.pcap'),
         'services': ('junit.xml', 'upstream.pcap', 'evidence.json')}[sys.argv[1]]
try:
    rows = json.loads((p / 'results.json').read_text())
    assert len(rows) == len(required) and {r['name'] for r in rows} == required
    assert all(r['error'] is None for r in rows)
    assert all((p / name).is_file() and (p / name).stat().st_size > 0 for name in files)
except (OSError, ValueError, TypeError, KeyError, AssertionError) as exc:
    raise SystemExit(f'Missing or failed mandatory {sys.argv[1]} evidence: {exc}')
print(f'All mandatory {sys.argv[1]} results and evidence present')
PY
}
