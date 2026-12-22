#!/bin/sh
set -eu
mkdir -p artifacts/media
# Probe runs as uid 10001; this directory contains synthetic evidence only.
chmod 0777 artifacts/media
rm -f artifacts/media/relay.pcap artifacts/media/asterisk.pcap
compose="docker compose -p ksip-media-lab -f lab/media/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/media/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
$compose up -d --build rtpengine asterisk capture-relay capture-sip ksip
$compose run --rm --build --no-deps --entrypoint python3 probe /fixtures/ng_smoke.py
$compose run --rm --no-deps probe
