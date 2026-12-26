#!/bin/sh
# Build and run the isolated KSIP parking gate using the project's existing caches.
set -eu
target_volume=${KSIP_PARKING_TARGET_VOLUME:-ksip-parking-target}
prebuilt_volume=${KSIP_PARKING_PREBUILT_VOLUME:-$target_volume}
guest_volume=${KSIP_PARKING_GUEST_VOLUME:-ksip-access-server-guest}
workspace=$(pwd)
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) workspace=$(cygpath -w "$workspace"); export MSYS_NO_PATHCONV=1 ;;
esac

if [ "${KSIP_PARKING_PREBUILT:-0}" = 1 ]; then
  : "${KSIP_PARKING_BINARY:?set the absolute container path of the prebuilt binary}"
  : "${KSIP_PARKING_SHA256:?set the binary SHA-256}"
  : "${KSIP_PARKING_COMPONENT:?set the absolute container path of the policy component}"
  : "${KSIP_PARKING_COMPONENT_SHA256:?set the component SHA-256}"
  docker run --rm --network none \
    -v "$workspace:/work:ro" \
    -v "$target_volume:/cache/forge-target:ro" \
    -v "$prebuilt_volume:/cache/prebuilt:ro" \
    -v "$guest_volume:/cache/guest:ro" \
    -e KSIP_PARKING_BINARY -e KSIP_PARKING_SHA256 \
    -e KSIP_PARKING_COMPONENT -e KSIP_PARKING_COMPONENT_SHA256 \
    -w /work ksip-dev:0.2.2 sh -ec '
      test -x "$KSIP_PARKING_BINARY"
      test -r "$KSIP_PARKING_COMPONENT"
      actual=$(sha256sum "$KSIP_PARKING_BINARY")
      test "${actual%% *}" = "$KSIP_PARKING_SHA256" || { echo "binary digest mismatch" >&2; exit 1; }
      actual=$(sha256sum "$KSIP_PARKING_COMPONENT")
      test "${actual%% *}" = "$KSIP_PARKING_COMPONENT_SHA256" || { echo "component digest mismatch" >&2; exit 1; }
      exec python3 scripts/parking_wire.py "$KSIP_PARKING_BINARY" "$KSIP_PARKING_COMPONENT"
    '
else
  # The guest script creates an artifacts directory, so copy its small source
  # tree into the container rather than writing generated files to the checkout.
  docker run --rm --network none \
    -v "$workspace:/work:ro" \
    -v ksip-registry:/cache/cargo \
    -v "$guest_volume:/cache/guest" \
    -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/guest/target \
    -e CARGO_BUILD_JOBS=2 -e KSIP_WS_POLICY_TARGET=127.0.0.1:5090 \
    -e KSIP_WS_POLICY_OUTPUT=/cache/guest/parking-policy.wasm \
    -w /work ksip-rust-sdk:0.1.0 sh -ec '
      mkdir -p /tmp/parking-guest/lab/ws-upstream-policy /tmp/parking-guest/wit
      cp -R lab/ws-upstream-policy/guest /tmp/parking-guest/lab/ws-upstream-policy/
      cp lab/ws-upstream-policy/build.sh /tmp/parking-guest/lab/ws-upstream-policy/
      cp -R wit/. /tmp/parking-guest/wit/
      cd /tmp/parking-guest
      sh lab/ws-upstream-policy/build.sh
    '
  docker run --rm --network none \
    -v "$workspace:/work:ro" \
    -v ksip-registry:/cache/cargo \
    -v "$target_volume:/cache/forge-target" \
    -v "$guest_volume:/cache/guest:ro" \
    -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
    -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
    -w /work ksip-dev:0.2.2 sh -ec '
      forge build --offline --locked -p ksip --features browser-edge --bin ksip
      sha256sum /cache/forge-target/debug/ksip /cache/guest/parking-policy.wasm
      exec python3 scripts/parking_wire.py /cache/forge-target/debug/ksip /cache/guest/parking-policy.wasm
    '
fi
