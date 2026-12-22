#!/bin/sh
set -eu
# Both builds use separate target directories so feature variants cannot overwrite each other.
mkdir -p artifacts
CARGO_TARGET_DIR=sdks/rust/target/production forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown
wasm-tools component new sdks/rust/target/production/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/rust-production.wasm
wasm-tools validate --features component-model artifacts/rust-production.wasm
CARGO_TARGET_DIR=sdks/rust/target/fixture forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features test-trap
wasm-tools component new sdks/rust/target/fixture/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/rust.wasm
wasm-tools validate --features component-model artifacts/rust.wasm
CARGO_TARGET_DIR=sdks/rust/target/proxy forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features proxy-lab
wasm-tools component new sdks/rust/target/proxy/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/proxy.wasm
wasm-tools validate --features component-model artifacts/proxy.wasm
CARGO_TARGET_DIR=sdks/rust/target/location forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features location-lab
wasm-tools component new sdks/rust/target/location/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/location.wasm
wasm-tools validate --features component-model artifacts/location.wasm
CARGO_TARGET_DIR=sdks/rust/target/failure forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features failure-lab
wasm-tools component new sdks/rust/target/failure/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/failure.wasm
wasm-tools validate --features component-model artifacts/failure.wasm
CARGO_TARGET_DIR=sdks/rust/target/phase5-deny forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features phase5-deny
wasm-tools component new sdks/rust/target/phase5-deny/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/phase5-deny.wasm
wasm-tools validate --features component-model artifacts/phase5-deny.wasm
CARGO_TARGET_DIR=sdks/rust/target/services forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features services-lab
wasm-tools component new sdks/rust/target/services/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/services.wasm
wasm-tools validate --features component-model artifacts/services.wasm
CARGO_TARGET_DIR=sdks/rust/target/ws forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features ws-lab
wasm-tools component new sdks/rust/target/ws/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/ws.wasm
wasm-tools validate --features component-model artifacts/ws.wasm
