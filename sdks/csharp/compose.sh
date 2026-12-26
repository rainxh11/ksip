#!/bin/sh
set -eu
# Run at the repository root; WASI_VIRT is the pinned built tool.
: "${WASI_VIRT:?set WASI_VIRT to the pinned wasi-virt executable}"
mkdir -p artifacts
case "${1:-diagnostic}" in
    diagnostic) ;;
    proxy)
        tmp=$(mktemp -d artifacts/csharp-proxy.XXXXXXXX)
        trap 'rm -rf "$tmp"' EXIT
        "$WASI_VIRT" artifacts/csharp-proxy-raw.wasm --allow-clocks -o "$tmp/router.wasm"
        mv "$tmp/router.wasm" artifacts/csharp-proxy.wasm
        exit 0
        ;;
    *) echo 'usage: compose.sh [diagnostic|proxy]' >&2; exit 2 ;;
esac
case "${KSIP_CSHARP_ALLOW_CLOCKS:-0}" in
    0) "$WASI_VIRT" sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm -o artifacts/csharp.wasm ;;
    1) "$WASI_VIRT" sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm --allow-clocks -o artifacts/csharp-clock.wasm ;;
    *) echo "KSIP_CSHARP_ALLOW_CLOCKS must be 0 or 1" >&2; exit 1 ;;
esac
