#!/bin/sh
set -eu
mkdir -p artifacts/stream-asterisk
compose="docker compose -p ksip-stream-asterisk -f lab/stream-asterisk/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/stream-asterisk/containers.log 2>&1 || true
  $compose exec -T asterisk asterisk -rx 'core show channels' \
    > artifacts/stream-asterisk/final-channels.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
$compose up -d --wait asterisk ksip ksip-tls capture
$compose exec -T asterisk asterisk -rx 'pjsip show endpoint ksip' \
  > artifacts/stream-asterisk/endpoint.log
# Do not rerun init and rotate the CA under the running server.
$compose run --rm --no-deps probe
