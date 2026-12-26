#!/bin/sh
# Reproducible clean-source SIP/media lab; invoke on a Linux Docker host.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
project="ksip-p1-sip-$$"
source_volume="${project}-source"
stage=$(mktemp -d "${TMPDIR:-/tmp}/ksip-p1-sip.XXXXXXXX")
cleanup() {
  docker compose -p "$project" -f "$root/lab/media/p1.compose.yml" down --remove-orphans >/dev/null 2>&1 || :
  docker volume rm "$source_volume" >/dev/null 2>&1 || :
  case "$stage" in "${TMPDIR:-/tmp}"/ksip-p1-sip.*) rm -rf -- "$stage";; esac
}
trap cleanup EXIT INT TERM
docker volume create "$source_volume" >/dev/null
docker run --rm --network none -v "$root:/repo:ro" -v "$source_volume:/snapshot" -w /repo ksip-dev:0.2.2 sh -ec '
  git -c safe.directory=/repo archive 83d3d71 -o /tmp/source.tar
  tar -xf /tmp/source.tar -C /snapshot'
docker run --rm --network none -v "$source_volume:/workspace:ro" -v ksip-registry:/cache/cargo -v ksip-p1-sip-target:/cache/forge-target -w /workspace \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target -e CARGO_PROFILE_RELEASE_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  ksip-dev:0.2.2 forge build --offline --locked --release --target x86_64-unknown-linux-musl -p ksip --bin ksip
docker run --rm --network none -v "$source_volume:/workspace:ro" -v ksip-registry:/cache/cargo -v ksip-p1-sip-guest:/cache/guest -w /workspace \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/guest/target -e CARGO_BUILD_JOBS=2 ksip-rust-sdk:0.1.0 sh -ec '
  forge build --offline --locked --manifest-path sdks/rust/Cargo.toml --release --target wasm32-unknown-unknown --features proxy-lab
  wasm-tools component new /cache/guest/target/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o /cache/guest/proxy-p1.wasm
  wasm-tools validate --features component-model /cache/guest/proxy-p1.wasm'
docker run --rm --network none -v "$stage:/out" -v ksip-p1-sip-target:/target:ro -v ksip-p1-sip-guest:/guest:ro ksip-dev:0.2.2 sh -ec '
  cp /target/x86_64-unknown-linux-musl/release/ksip /out/ksip
  cp /guest/proxy-p1.wasm /out/router.wasm'
cp "$root/lab/media/p1-server.toml" "$stage/server.toml"
docker build -t ksip-p1-sip-server:83d3d71 -f "$root/lab/media/p1-server.Dockerfile" "$stage"
if docker compose -p "$project" -f "$root/lab/media/p1.compose.yml" up --build --abort-on-container-exit --exit-code-from probe --attach probe; then
  :
else
  docker compose -p "$project" -f "$root/lab/media/p1.compose.yml" logs --no-color --tail 80 ksip relay asterisk capture >&2 || :
  exit 1
fi