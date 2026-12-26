#!/bin/sh
set -eu
root=$1
out=$2
mkdir -p "$out/wit"
cp "$root/wit/router.wit" "$out/wit/router.wit"
cp "$root/sdks/rust/Cargo.lock" "$out/Cargo.lock"
cp "$root/sdks/rust/starter.rs" "$out/src/sdk.rs"
cp "$root/scripts/install_forge_linux.sh" "$out/install-forge.sh"
