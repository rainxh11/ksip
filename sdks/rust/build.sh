#!/bin/sh
set -eu
# Run in the pinned Rust component tool image from the repository root.
CARGO_TARGET_DIR=sdks/rust/target forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features test-trap
mkdir -p artifacts
wasm-tools component new sdks/rust/target/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/rust.wasm
wasm-tools validate --features component-model artifacts/rust.wasm
