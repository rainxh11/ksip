#!/bin/sh
# Run inside ksip-rust-sdk:0.1.0 with an isolated Forge target volume.
set -eu
root=${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR}
export CARGO_TARGET_DIR="$root/guest"
name=guest
if [ "${1:-}" = "database" ]; then
  export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="custom"'
  name=database
  set -- --features database
elif [ "${1:-}" = "managed" ]; then
  name=managed
  set -- --features managed
elif [ "${1:-}" = "candidate" ]; then
  name=candidate
  set -- --features candidate
fi
forge build "$@" --locked --offline --manifest-path crates/runtime/fixtures/external-guest/Cargo.toml \
  --target wasm32-unknown-unknown --release
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_external_test_guest.wasm" -o "$root/$name.wasm"
wasm-tools validate --features component-model "$root/$name.wasm"
wasm-tools component wit "$root/$name.wasm" > "$root/$name.wit"
head -20 "$root/$name.wit"
