#!/bin/sh
# Invoke from the repository root with ksip:lab and rust-production.wasm built.
set -eu
project=ksip-registrar-lab
mkdir -p artifacts/registrar
cleanup() {
  docker compose -p "$project" -f lab/registrar/compose.yml logs --no-color ksip > artifacts/registrar/ksip.log || true
  docker compose -p "$project" -f lab/registrar/compose.yml down --volumes
}
trap cleanup EXIT
docker compose -p "$project" -f lab/registrar/compose.yml --profile clients build alice bob
docker compose -p "$project" -f lab/registrar/compose.yml up --build -d ksip
docker compose -p "$project" -f lab/registrar/compose.yml --profile clients run --rm --no-deps alice
docker compose -p "$project" -f lab/registrar/compose.yml --profile clients run --rm --no-deps bob
