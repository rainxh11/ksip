#!/bin/sh
# Invoke from the repository root after building ksip:lab and artifacts/proxy.wasm.
set -eu
for target in a b; do
  (
    export LAB_TARGET="$target"
    if [ "$target" = a ]; then PROXY_CONFIG=proxy.toml; else PROXY_CONFIG=proxy-b.toml; fi
    export PROXY_CONFIG
    mkdir -p "artifacts/asterisk/$target"
    cleanup() {
      docker compose -p "ksip-asterisk-$target" -f lab/asterisk/compose.yml logs --no-color > "artifacts/asterisk/$target/containers.log" || true
      docker compose -p "ksip-asterisk-$target" -f lab/asterisk/compose.yml down --volumes
    }
    trap cleanup EXIT
    docker compose -p "ksip-asterisk-$target" -f lab/asterisk/compose.yml up --build --abort-on-container-exit --exit-code-from probe
  )
done
