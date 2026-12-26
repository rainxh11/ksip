#!/bin/sh
set -eu
: "${CARGO_TARGET_DIR:?target directory required}"
: "${KSIP_PARKING_GENERATION_OUTPUT:?output directory required}"
mkdir -p "$KSIP_PARKING_GENERATION_OUTPUT"
for mode in allow deny deny-inbound trap-inbound; do
  KSIP_PARKING_POLICY_MODE=$mode forge build --offline --locked \
    --manifest-path lab/parking/generation-guest/Cargo.toml \
    --target wasm32-unknown-unknown --release
  wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_ws_policy_test_guest.wasm" \
    -o "$KSIP_PARKING_GENERATION_OUTPUT/$mode.wasm"
  wasm-tools validate --features component-model "$KSIP_PARKING_GENERATION_OUTPUT/$mode.wasm"
done
