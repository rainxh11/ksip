#!/bin/sh
# Set KSIP_ASTERISK_IMAGE or use local ksip:lab. Requires artifacts/proxy.wasm.
set -eu
export LAB_TARGET=group PROXY_CONFIG=proxy-group.toml
mkdir -p artifacts/asterisk/group
cleanup() {
  docker compose -p ksip-asterisk-group -f lab/asterisk/compose.yml logs --no-color > artifacts/asterisk/group/containers.log || true
  docker compose -p ksip-asterisk-group -f lab/asterisk/compose.yml down --volumes
}
trap cleanup EXIT
docker compose -p ksip-asterisk-group -f lab/asterisk/compose.yml up --build --abort-on-container-exit --exit-code-from probe
