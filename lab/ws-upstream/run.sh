#!/bin/sh
# Isolated synthetic HTTP and SIP peers, with no host ports or external services.
set -eu
docker run --rm --network none \
  -v "$(pwd):/work" -v ksip-registry:/cache/cargo \
  -v ksip-admit-target:/cache/forge-target -w /work \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  ksip-dev:0.2.2 sh -ec '
    forge test --locked -p ksip --features browser-edge --test ws_upstream
    forge clippy --locked -p ksip --features browser-edge --all-targets -- -D warnings
  '
