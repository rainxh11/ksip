#!/bin/sh
set -eu
# Run inside ksip-dev:0.2.2 with WASI_VIRT_OUT on a mounted volume.
: "${WASI_VIRT_OUT:?set WASI_VIRT_OUT to the desired binary path}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone --quiet https://github.com/bytecodealliance/wasi-virt.git "$tmp/source"
cd "$tmp/source"
git checkout --quiet ee89fc81d89cf30665c495a3a887ca6ed65b763b
export RUSTUP_TOOLCHAIN=1.99.1
export CARGO_TARGET_DIR="$tmp/target"
export CARGO_BUILD_JOBS=2
forge build --locked --release --no-default-features -p wasi-virt
cp "$CARGO_TARGET_DIR/release/wasi-virt" "$WASI_VIRT_OUT"
