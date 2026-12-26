#!/bin/sh
set -eu
run=$KSIP_LAB_OUTPUT
[ -s artifacts/proxy.wasm ]
expected=$(docker image inspect --format '{{.Id}}' "$KSIP_LAB_SERVER_IMAGE")
export KSIP_LAB_PROBE_IMAGE="ksip:$COMPOSE_PROJECT_NAME-probe"
existing=$(docker image ls -q --filter "reference=$KSIP_LAB_PROBE_IMAGE")
[ -z "$existing" ] || { echo 'Probe image tag already exists' >&2; exit 2; }
remove_probe() {
    rc=$?
    trap - EXIT INT TERM
    if docker image inspect "$KSIP_LAB_PROBE_IMAGE" >/dev/null 2>&1; then
        docker image rm "$KSIP_LAB_PROBE_IMAGE" > "$run/remove-probe.log" 2>&1 || rc=1
    fi
    exit "$rc"
}
trap remove_probe EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for target in a b; do
    (
        project="$COMPOSE_PROJECT_NAME-$target"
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
        if [ "$target" = a ]; then
            timeout -k 15 1200 "$@" build probe-net > "$out/build.log" 2>&1 || {
                tail -40 "$out/build.log" >&2
                exit 1
            }
        fi
        timeout -k 15 1200 "$@" up -d --no-build > "$out/start.log" 2>&1 || {
            tail -40 "$out/start.log" >&2
            exit 1
        }
        docker inspect --format '{{.Image}}' "$("$@" ps -q ksip)" > "$out/server-image"
        [ "$(cat "$out/server-image")" = "$expected" ]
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
