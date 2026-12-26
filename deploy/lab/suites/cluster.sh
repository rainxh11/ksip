#!/bin/sh
# Real loopback cluster calls and restart/rollback on distinct releases.
. deploy/lab/suites/process-common.sh
: "${KSIP_LAB_OLD_SERVER_IMAGE:?set a distinct compatible older KSIP image}"
[ -s artifacts/location.wasm ] || { echo 'missing artifacts/location.wasm' >&2; exit 2; }
extract "$KSIP_LAB_OLD_SERVER_IMAGE" "$output/.bin/old-ksip"
if cmp -s "$output/.bin/ksip" "$output/.bin/old-ksip"; then
    echo 'cluster upgrade requires distinct old and new server binaries' >&2; exit 2
fi
docker image inspect --format '{{.Id}}' "$KSIP_LAB_OLD_SERVER_IMAGE" > "$output/old-server-image.txt"
sha256sum "$output/.bin/old-ksip" artifacts/location.wasm > "$output/cluster-input-sha256.txt"
run_gate cluster-live lab/cluster-sip/live.py
require_marker cluster-live 'PASS owner loss during wait expires locally and denies new parking'
run_gate cluster-upgrade lab/cluster-sip/upgrade.py
require_marker cluster-upgrade 'PASS restart-based upgrade and rollback; active calls do not survive process loss'
