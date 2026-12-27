#!/bin/sh
# Run inside ksip-rust-sdk:0.1.0 with an isolated Forge target volume.
set -eu
root=${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR}
export CARGO_TARGET_DIR="$root/guest"
forge build --locked --offline --manifest-path crates/runtime/fixtures/external-guest/Cargo.toml \
  --target wasm32-unknown-unknown --release
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_external_test_guest.wasm" -o "$root/guest.wasm"
wasm-tools validate --features component-model "$root/guest.wasm"
wasm-tools component wit "$root/guest.wasm" > "$root/external-guest.wit"
head -20 "$root/external-guest.wit"
