#!/bin/sh
set -eu
# Run from repository root after building ksip:lab and artifacts/csharp-clock.wasm.
mkdir -p artifacts/csharp-lab
cleanup() {
  status=$?
  trap - EXIT
  docker compose -p ksip-csharp-lab -f lab/csharp/compose.yml logs --no-color > artifacts/csharp-lab/containers.log 2>&1 || true
  docker compose -p ksip-csharp-lab -f lab/csharp/compose.yml down --volumes >> artifacts/csharp-lab/containers.log 2>&1 || true
  exit "$status"
}
trap cleanup EXIT
set +e
timeout 20s docker run --rm --network none \
  --mount "type=bind,src=$(pwd)/lab/csharp/strict.toml,dst=/lab/server.toml,readonly" \
  --mount "type=bind,src=$(pwd)/artifacts/csharp-clock.wasm,dst=/lab/router.wasm,readonly" \
  ksip:lab --config /lab/server.toml > artifacts/csharp-lab/strict.log 2>&1
status=$?
set -e
if [ "$status" -eq 0 ] || [ "$status" -eq 124 ] || ! grep -q 'component compilation failed' artifacts/csharp-lab/strict.log; then
  echo "strict-profile linker denial check failed (exit $status)" >&2
  exit 1
fi
printf 'strict-profile rejected component; exit=%s\n' "$status"
docker compose -p ksip-csharp-lab -f lab/csharp/compose.yml up --build --abort-on-container-exit --exit-code-from probe
