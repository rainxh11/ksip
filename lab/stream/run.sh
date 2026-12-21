#!/bin/sh
set -eu
mkdir -p artifacts/stream
compose="docker compose -p ksip-stream-lab -f lab/stream/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/stream/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
$compose up -d --build ksip
$compose build probe
$compose run --rm probe
