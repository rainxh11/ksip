#!/bin/sh
set -eu
# Run at the repository root; WASI_VIRT is the pinned built tool.
: "${WASI_VIRT:?set WASI_VIRT to the pinned wasi-virt executable}"
mkdir -p artifacts
case "${KSIP_CSHARP_ALLOW_CLOCKS:-0}" in
    0) "$WASI_VIRT" sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm -o artifacts/csharp.wasm ;;
    1) "$WASI_VIRT" sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm --allow-clocks -o artifacts/csharp-clock.wasm ;;
    *) echo "KSIP_CSHARP_ALLOW_CLOCKS must be 0 or 1" >&2; exit 1 ;;
esac
