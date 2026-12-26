#!/bin/sh
set -eu
# Run in the KSIP SDK container from the repository root.
mkdir -p artifacts
forge build --offline --locked --manifest-path lab/ws-upstream-policy/guest/Cargo.toml --target wasm32-unknown-unknown --release
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_ws_policy_test_guest.wasm" -o artifacts/ws-upstream-policy.wasm
wasm-tools validate --features component-model artifacts/ws-upstream-policy.wasm
