#!/bin/sh
# Run from repository root; no ports or external services are used.
set -eu
docker run --rm --network none \
  -v "$(pwd):/workspace" -v ksip-cache:/cache -v ksip-registry:/cache/cargo \
  -w /workspace -e CARGO_INCREMENTAL=0 -e CARGO_BUILD_JOBS=4 \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 \
  -e KSIP_OUTBOUND_WIRE="${KSIP_OUTBOUND_WIRE:-0}" \
  -e KSIP_WS_CALLS="${KSIP_WS_CALLS:-0}" \
  ksip-dev:0.2.2 sh -ec '
    forge build --offline --locked -p ksip --bin ksip --features browser-edge
    timeout 120s python3 -Bu lab/ws-registrar/wire.py /cache/forge-target/debug/ksip
  '
