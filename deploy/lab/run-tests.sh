#!/bin/sh
# Run from a Linux Docker host. Each suite gets fresh evidence and a deadline.
set -eu
usage() {
    echo 'usage: sh deploy/lab/run-tests.sh --suite basic|media|deferred|cluster|reference|fault|services|load|all' >&2
    exit 2
}
[ "$#" = 2 ] && [ "$1" = --suite ] || usage
case "$2" in
    all) suites='basic media deferred cluster reference fault' ;;
    basic|media|deferred|cluster|reference|fault|services|load) suites=$2 ;;
    *) usage ;;
esac
cd "$(dirname "$0")/../.."
command -v timeout >/dev/null
docker compose version
case " $suites " in
    *' cluster '*) : "${KSIP_LAB_OLD_SERVER_IMAGE:?set an older compatible KSIP release for the rollback check}" ;;
esac
case " $suites " in
    *' deferred '*) : "${KSIP_LAB_GENERATIONS:?set the absolute directory of built parking generations}" ;;
esac
mkdir -p artifacts
run=$(mktemp -d "$PWD/artifacts/plan-$2-XXXXXXXX")
project=ksip-$(basename "$run" | tr '[:upper:]' '[:lower:]')
echo "Evidence $run"
built=''
cleanup() {
    rc=$?
    trap - EXIT INT TERM
    if [ -n "$built" ]; then
        docker image rm "$built" > "$run/remove-image.log" 2>&1 || rc=1
    fi
    printf 'exit=%s\n' "$rc" > "$run/status"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [ -z "${KSIP_LAB_SERVER_IMAGE:-}" ]; then
    KSIP_LAB_SERVER_IMAGE="ksip:$project"
    existing=$(docker image ls -q --filter "reference=$KSIP_LAB_SERVER_IMAGE")
    [ -z "$existing" ] || { echo 'Candidate image already exists' >&2; exit 2; }
    timeout -k 15 1200 docker build --build-arg KSIP_FEATURES=browser-edge -t "$KSIP_LAB_SERVER_IMAGE" .
    built=$KSIP_LAB_SERVER_IMAGE
fi
case "$KSIP_LAB_SERVER_IMAGE" in ksip:?*) ;; *) echo 'Expected a local ksip:<tag> release' >&2; exit 2 ;; esac
export KSIP_LAB_SERVER_IMAGE
image_id() { docker image inspect --format '{{.Id}}' "$KSIP_LAB_SERVER_IMAGE"; }
expected=$(image_id)
printf '%s\n' "$expected" > "$run/server-image"
for suite in $suites; do
    export COMPOSE_PROJECT_NAME="$project-$suite" KSIP_LAB_OUTPUT="$run/$suite"
    mkdir "$KSIP_LAB_OUTPUT"
    [ "$(image_id)" = "$expected" ]
    echo "Running $suite"
    rc=0
    timeout -k 120 1800 sh "deploy/lab/suites/$suite.sh" > "$run/$suite.log" 2>&1 || rc=$?
    if [ "$(image_id)" != "$expected" ]; then rc=1; fi
    printf '%s %s\n' "$suite" "$rc" >> "$run/results"
    if [ "$rc" -ne 0 ]; then
        tail -40 "$run/$suite.log" >&2
        exit "$rc"
    fi
    tail -15 "$run/$suite.log"
    echo "PASS $suite"
done
