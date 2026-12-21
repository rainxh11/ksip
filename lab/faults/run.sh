#!/bin/sh
set -eu
mkdir -p artifacts/faults
compose="docker compose -p ksip-fault-lab -f lab/faults/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/faults/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
$compose up -d --build ksip upstream alternate capture
$compose build probe
$compose run --rm probe
