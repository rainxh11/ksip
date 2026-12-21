#!/bin/sh
set -eu
mkdir -p artifacts/faults-fork
compose="docker compose -p ksip-fork-lab -f lab/faults/fork-compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/faults-fork/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
$compose up -d --build ksip peer-a peer-b
$compose build probe
$compose run --rm probe
