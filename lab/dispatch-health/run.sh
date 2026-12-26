#!/bin/sh
set -eu
compose="docker compose -p ksip-dispatch-health -f lab/dispatch-health/compose.yml"
cleanup() { $compose down --volumes --remove-orphans || true; }
trap cleanup EXIT INT TERM
$compose build dns a b probe
$compose up -d dns a
$compose up -d ksip
$compose run --rm --no-deps probe a
$compose up -d b
$compose stop a
$compose run --rm --no-deps probe b
$compose stop b
$compose start a
$compose run --rm --no-deps probe a
$compose stop a b
$compose run --rm --no-deps probe none
printf '%s\n' 'PASS live probes, target failure and recovery'
