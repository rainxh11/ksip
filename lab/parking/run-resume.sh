#!/bin/sh
# Build the real server and four policy generations, then exercise signed reloads.
set -eu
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
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  -w /work ksip-dev:0.2.2 sh -ec '
    forge build --offline --locked -p ksip --features browser-edge --bin ksip
    sha256sum /cache/forge-target/debug/ksip /cache/guest/parking-generations/*.wasm
    exec python3 lab/parking/resume_wire.py /cache/forge-target/debug/ksip \
      /cache/guest/parking-generations/allow.wasm /cache/guest/parking-generations/deny-inbound.wasm /cache/guest/parking-generations/trap-inbound.wasm
  '
