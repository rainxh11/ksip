#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
project=ksip-rtp-extended
compose="docker compose -p $project -f lab/media/compose.yml"
cleanup() { $compose down --remove-orphans; }
trap cleanup EXIT INT TERM
$compose up -d --build rtpengine
docker run --rm --network "${project}_lab" \
  -v "$PWD:/workspace" -v ksip-registry:/cache/cargo \
  -v ksip-admit-target:/cache/forge-target \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target/media-p1 \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  -w /workspace ksip-dev:0.2.2 forge test --offline --locked -p ksip-media real_relay_ -- --ignored