#!/bin/sh
set -eu
compose="docker compose -p ksip-stream-proxy -f lab/stream-proxy/compose.yml"
cleanup() { $compose logs --no-color || true; $compose down --volumes --remove-orphans || true; }
trap cleanup EXIT INT TERM
$compose up -d tcp-server tls-server upstream
$compose run --rm --no-deps probe python3 -B /lab/deadline_probe.py
$compose run --rm --no-deps probe
$compose run --rm --no-deps outbound-credentials
$compose up -d --no-deps tcp-upstream tls-upstream outbound-tcp outbound-tls
$compose run --rm --no-deps outbound-probe
$compose up -d --no-deps bad-tls-upstream outbound-bad-tls
$compose run --rm --no-deps bad-probe
$compose stop bad-tls-upstream outbound-bad-tls
$compose up -d --no-deps both-upstream both-server
$compose run --rm --no-deps both-probe
