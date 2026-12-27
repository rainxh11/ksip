#!/bin/sh
# Run from the repo root on a Linux Docker host with prebuilt inputs.
set -eu
image=${KSIP_LAB_SERVER_IMAGE:?supply a KSIP image}
case "$image" in ksip:?*) ;; *) exit 2;; esac
test -s artifacts/desk-phone-lab.wasm
root=$(mktemp -d "$PWD/artifacts/desk-XXXXXXXX")
chmod 755 "$root"
echo "Evidence $root"
id=$(docker image inspect "$image" --format '{{.Id}}')
printf '%s\n' "$id" > "$root/server-image"
cid=$(docker create --network none "$id")
cleanup(){
    rc=$?
    trap - EXIT INT TERM
    docker rm "$cid" >/dev/null || rc=1
    rm -f "$root/ksip" || rc=1
    printf 'exit=%s\n' "$rc" > "$root/status"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker cp "$cid:/usr/local/bin/ksip" "$root/ksip"
chmod 755 "$root/ksip"
sha256sum "$root/ksip" artifacts/desk-phone-lab.wasm > "$root/inputs"
docker run --rm --network none --user 10001:10001 --cap-drop ALL --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
    -v "$PWD/lab:/work/lab:ro" -v "$root/ksip:/candidate:ro" \
    -v "$PWD/artifacts/desk-phone-lab.wasm:/policy.wasm:ro" -w /work \
    ksip-dev:0.2.2 timeout 180 python3 -Bu lab/desk-phones/probe.py /candidate /policy.wasm \
    > "$root/results.log" 2>&1 || { cat "$root/results.log"; exit 1; }
cat "$root/results.log"
test "$(docker image inspect "$image" --format '{{.Id}}')" = "$id"
