#!/bin/sh
# Build the real server and policy generations, then exercise signed reloads.
set -eu
case "${1:-reload}" in
  reload|resume|race|typed) suite=${1:-reload} ;;
  *) echo 'usage: run-reload.sh [reload|resume|race|typed]' >&2; exit 2 ;;
esac
target_volume=${KSIP_PARKING_TARGET_VOLUME:-ksip-parking-target}
guest_volume=${KSIP_PARKING_GUEST_VOLUME:-ksip-access-server-guest}
workspace=$(pwd)
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) workspace=$(cygpath -w "$workspace"); export MSYS_NO_PATHCONV=1 ;;
esac

docker run --rm --network none \
  -v "$workspace:/work:ro" -v ksip-registry:/cache/cargo \
  -v "$guest_volume:/cache/guest" \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/guest/target \
  -e CARGO_BUILD_JOBS=2 -e KSIP_PARKING_GENERATION_OUTPUT=/cache/guest/parking-generations \
  -w /work ksip-rust-sdk:0.1.0 sh -ec '
    mkdir -p /tmp/parking-reload/lab/parking /tmp/parking-reload/wit
    cp -R lab/parking/generation-guest /tmp/parking-reload/lab/parking/
    cp lab/parking/build-generations.sh /tmp/parking-reload/lab/parking/
    cp -R wit/. /tmp/parking-reload/wit/
    cd /tmp/parking-reload
    sh lab/parking/build-generations.sh
  '

docker run --rm --network none \
  -v "$workspace:/work:ro" -v ksip-registry:/cache/cargo \
  -v "$target_volume:/cache/forge-target" -v "$guest_volume:/cache/guest:ro" \
  -e KSIP_PARK_SUITE="$suite" \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  -w /work ksip-dev:0.2.2 sh -ec '
    python3 -B lab/parking/test_listener_ports.py
    if [ "$KSIP_PARK_SUITE" = race ]; then
      export KSIP_RACE_COMPONENT=/cache/guest/parking-generations/allow.wasm
      exec forge test --offline --locked -p ksip --bin ksip --all-features -- \
        --exact access_server::registration_admission_race --ignored --nocapture
    fi
    forge build --offline --locked -p ksip --features browser-edge --bin ksip
    sha256sum /cache/forge-target/debug/ksip /cache/guest/parking-generations/*.wasm
    if [ "$KSIP_PARK_SUITE" = typed ]; then
      python3 -B lab/parking/test_journal_audit.py
      dir=/cache/guest/parking-generations
      forge run --offline --locked -p ksip-runtime --bin failure_conformance -- --deferred "$dir"
      forge run --offline --locked -p ksip-runtime --bin failure_conformance -- --late-fork "$dir"
      forge run --offline --locked -p ksip-runtime --bin failure_conformance -- --live-fork "$dir"
      export KSIP_RACE_COMPONENT="$dir/typed-registration-only.wasm"
      export KSIP_RACE_WAKE_COMPONENT="$dir/typed-allow.wasm"
      export KSIP_RACE_FORK_COMPONENT="$dir/typed-fork-allow.wasm"
      export KSIP_RACE_LIVE_COMPONENT="$dir/typed-live-allow.wasm"
      export KSIP_PARKING_GENERATION_OUTPUT="$dir"
      forge test --offline --locked -p ksip --lib --all-features -- \
        --exact access::policy::tests::live_fork_requires_both_grants_and_preserves_exports --ignored
      forge test --offline --locked -p ksip --bin ksip --all-features -- \
        --exact access_server::registration_admission_race --ignored --nocapture
      timeout 270 forge test --offline --locked -p ksip --bin ksip --all-features -- \
        --exact access_server::deferred_churn_drain --ignored --nocapture
      timeout 210 python3 -Bu lab/parking/late_fork_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-allow.wasm" "$dir/typed-fork-allow.wasm" \
        "$dir/typed-fork-deny.wasm" "$dir/typed-fork-trap.wasm"
      timeout 210 python3 -Bu lab/parking/late_fork_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-allow.wasm" "$dir/typed-live-allow.wasm" \
        "$dir/typed-live-deny.wasm" "$dir/typed-live-trap.wasm"
      timeout 170 python3 -Bu lab/parking/live_fork_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-live-allow.wasm" "$dir/typed-live-deny.wasm" "$dir/typed-live-trap.wasm" "$dir/typed-fork-allow.wasm"
      timeout 90 python3 -Bu lab/parking/offline_devices_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-fork-allow.wasm"
      timeout 110 python3 -Bu lab/parking/push_outcome_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-live-allow.wasm"
      timeout 110 python3 -Bu lab/parking/journal_capacity_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-live-allow.wasm"
      timeout 210 python3 -Bu lab/parking/deferred_churn_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-fork-allow.wasm"
      exec timeout 180 python3 -Bu lab/parking/typed_wire.py /cache/forge-target/debug/ksip \
        "$dir/typed-allow.wasm" "$dir/typed-deny.wasm" "$dir/typed-trap.wasm" \
        "$dir/typed-oversize.wasm" "$dir/typed-schema.wasm" "$dir/typed-reject.wasm" \
        "$dir/allow.wasm" "$dir/typed-registration-only.wasm" "$dir/typed-mismatch.wasm"
    fi
    if [ "$KSIP_PARK_SUITE" = resume ]; then
      forge run --offline --locked -p ksip-runtime --bin failure_conformance -- \
        --parking /cache/guest/parking-generations
      exec timeout 120 python3 -Bu lab/parking/resume_wire.py /cache/forge-target/debug/ksip \
        /cache/guest/parking-generations/allow.wasm /cache/guest/parking-generations/deny-inbound.wasm \
        /cache/guest/parking-generations/trap-inbound.wasm
    fi
    exec timeout 120 python3 -Bu lab/parking/reload_wire.py /cache/forge-target/debug/ksip \
      /cache/guest/parking-generations/allow.wasm /cache/guest/parking-generations/deny.wasm
  '
