#!/bin/sh
# Linux Docker host. Run both fixed upstream assignments in isolated projects.
set -eu
if [ "$#" -ne 2 ] || [ "$1" != --suite ] || [ "$2" != basic ]; then
    echo "usage: sh deploy/lab/run-tests.sh --suite basic" >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
[ -s artifacts/proxy.wasm ] || { echo "Build artifacts/proxy.wasm first" >&2; exit 2; }
command -v timeout >/dev/null
docker compose version
run=$(mktemp -d "$PWD/artifacts/plan-basic-XXXXXXXX")
suffix=$(basename "$run" | tr '[:upper:]' '[:lower:]')
export KSIP_LAB_SERVER_IMAGE=ksip:plan-basic
echo "Evidence $run"
for target in a b; do
    (
        project="ksip-$suffix-$target"
        out="$run/$target"
        mkdir -p "$out/wire"
        export KSIP_LAB_OUTPUT="$out/wire" LAB_TARGET="$target"
        if [ "$target" = a ]; then PROXY_CONFIG=proxy.toml; else PROXY_CONFIG=proxy-b.toml; fi
        export PROXY_CONFIG
        set -- docker compose -p "$project" -f deploy/lab/compose.yaml --profile basic
        for resource in container network volume; do
            # A lookup failure is not proof that the namespace is unused.
            flag=-q
            if [ "$resource" = container ]; then flag=-aq; fi
            existing=$(docker "$resource" ls "$flag" --filter "label=com.docker.compose.project=$project")
            [ -z "$existing" ] || { echo "Project collision: $project" >&2; exit 1; }
        done
        cleanup() {
            rc=$?
            trap - EXIT INT TERM
            timeout -k 10 45 "$@" logs --no-color > "$out/services.log" 2>&1 || rc=1
            timeout -k 10 90 "$@" down -v --remove-orphans > "$out/cleanup.log" 2>&1 || rc=1
            printf 'exit=%s\n' "$rc" > "$out/status"
            exit "$rc"
        }
        trap 'cleanup "$@"' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        # Run the second assignment against the very same release and probe.
        build=--build
        if [ "$target" = b ]; then build=--no-build; fi
        timeout -k 15 1200 "$@" up -d "$build" > "$out/start.log" 2>&1 || {
            tail -40 "$out/start.log" >&2
            exit 1
        }
        docker inspect --format '{{.Image}}' "$("$@" ps -q ksip)" > "$out/server-image"
        if [ "$target" = b ]; then cmp "$run/a/server-image" "$out/server-image"; fi
        timeout -k 10 210 docker compose -p "$project" -f deploy/lab/compose.yaml \
            run --rm test-runner --suite basic > "$out/probe.log" 2>&1 || {
            tail -40 "$out/probe.log" >&2
            exit 1
        }
        cat "$out/probe.log"
        for file in results.json junit.xml upstream-summary.json a.pcap b.pcap; do
            [ -s "$out/wire/ksip-basic/$file" ] || { echo "Missing $file" >&2; exit 1; }
        done
        for pbx in asterisk-a asterisk-b; do
            timeout -k 5 20 "$@" exec -T "$pbx" asterisk -rx 'core show channels count' > "$out/$pbx.log"
            grep -qx '0 active calls' "$out/$pbx.log"
            grep -qx '0 active channels' "$out/$pbx.log"
        done
    )
    echo "PASS upstream $target with idle PBXs and completed cleanup"
done
