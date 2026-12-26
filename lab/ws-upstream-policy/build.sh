#!/bin/sh
set -eu
# Run in the KSIP SDK container from the repository root.
mkdir -p artifacts
output=${KSIP_WS_POLICY_OUTPUT:-artifacts/ws-upstream-policy.wasm}
forge build --offline --locked --manifest-path lab/ws-upstream-policy/guest/Cargo.toml --target wasm32-unknown-unknown --release
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_ws_policy_test_guest.wasm" -o "$output"
wasm-tools validate --features component-model "$output"
