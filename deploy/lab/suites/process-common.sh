#!/bin/sh
# Sourced by the isolated process suites from the repository root.
set -eu
: "${KSIP_LAB_OUTPUT:?set an empty absolute output directory}"
: "${KSIP_LAB_SERVER_IMAGE:?set the prebuilt KSIP server image}"
: "${COMPOSE_PROJECT_NAME:?set a fresh ksip project namespace}"
case "$KSIP_LAB_OUTPUT" in /*) ;; *) echo 'KSIP_LAB_OUTPUT must be absolute' >&2; exit 2 ;; esac
case "$COMPOSE_PROJECT_NAME" in ksip-*) ;; *) echo 'project must start with ksip-' >&2; exit 2 ;; esac
case "$COMPOSE_PROJECT_NAME" in *[!a-z0-9_-]*) echo 'invalid project name' >&2; exit 2 ;; esac
[ -d "$KSIP_LAB_OUTPUT" ] && [ -z "$(ls -A "$KSIP_LAB_OUTPUT")" ] || {
    echo 'output must be an existing empty directory' >&2; exit 2;
}
workspace=$(pwd -P)
output=$(cd "$KSIP_LAB_OUTPUT" && pwd -P)
ids=''
cleanup() {
    rc=$?
    trap - EXIT INT TERM
    for id in $ids; do docker rm -f "$id" >/dev/null 2>&1 || rc=1; done
    if [ -d "$output/.bin" ]; then rm -f "$output/.bin/ksip" "$output/.bin/old-ksip"; rmdir "$output/.bin" || rc=1; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$output/.bin"
chmod 755 "$output/.bin"
extract() {
    image=$1 dest=$2
    id=$(docker create --network none "$image")
    ids="$id $ids"
    docker cp "$id:/usr/local/bin/ksip" "$dest"
    chmod 755 "$dest"
    docker rm "$id" >/dev/null
    ids=${ids#"$id "}
}
extract "$KSIP_LAB_SERVER_IMAGE" "$output/.bin/ksip"
docker image inspect --format '{{.Id}}' "$KSIP_LAB_SERVER_IMAGE" > "$output/server-image.txt"
sha256sum "$output/.bin/ksip" > "$output/server-sha256.txt"

# Invoke one existing Python process gate. No ports or external network are available.
run_gate() {
    label=$1; shift
    id=$(docker create --network none --user 10001:10001 \
        --label "com.docker.compose.project=$COMPOSE_PROJECT_NAME" \
        -v "$workspace/lab:/work/lab:ro" -v "$workspace/scripts:/work/scripts:ro" \
        -v "$workspace/artifacts:/work/artifacts:ro" -v "$output/.bin:/bins:ro" \
        -v "${KSIP_LAB_GENERATIONS:-$workspace/artifacts}:/generations:ro" \
        -e NO_COLOR=1 -e KSIP_BIN=/bins/ksip -e KSIP_OLD_BIN=/bins/old-ksip \
        -e KSIP_TEST_COMPONENT=/work/artifacts/location.wasm \
        -w /work ksip-dev:0.2.2 python3 -Bu "$@")
    ids="$id $ids"
    if ! docker start -a "$id" > "$output/$label.log" 2>&1; then
        echo "FAIL $label; see $output/$label.log" >&2
        return 1
    fi
    docker rm "$id" >/dev/null
    ids=${ids#"$id "}
    echo "PASS $label"
}
require_marker() {
    grep -Fqx "$2" "$output/$1.log" || { echo "Missing success marker in $1: $2" >&2; exit 1; }
}
