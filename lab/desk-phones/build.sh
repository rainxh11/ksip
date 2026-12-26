#!/bin/sh
set -eu

# Run from the repository root inside the KSIP SDK Docker image, which supplies
# pinned 0xtlt Forge v0.2.2, the Rust wasm target, and wasm-tools.
: "${CARGO_TARGET_DIR:=$PWD/sdks/rust/target}"
export CARGO_TARGET_DIR
output=${KSIP_DESK_OUTPUT:-artifacts/desk-phone-lab.wasm}
mkdir -p "$(dirname "$output")"

forge test --offline --locked --manifest-path sdks/rust/Cargo.toml --features location-lab
forge test --offline --locked --manifest-path sdks/rust/Cargo.toml --features desk-phone-lab
forge build --offline --locked --manifest-path sdks/rust/Cargo.toml --features desk-phone-lab --target wasm32-unknown-unknown --release
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_rust_router.wasm" -o "$output"
wasm-tools validate --features component-model "$output"
