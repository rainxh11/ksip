#!/bin/sh
set -eu
# Run in the pinned KSIP Linux development image from the repository root.
CARGO_TARGET_DIR=sdks/rust/target forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-wasip2 --features test-trap
mkdir -p artifacts
cp sdks/rust/target/wasm32-wasip2/release/ksip_rust_router.wasm artifacts/rust.wasm
