#!/bin/sh
set -eu
compose="docker compose -p ksip-stream-proxy -f lab/stream-proxy/compose.yml"
cleanup() { $compose logs --no-color || true; $compose down --volumes --remove-orphans || true; }
trap cleanup EXIT INT TERM
$compose up -d tcp-server tls-server upstream
$compose run --rm --no-deps probe
