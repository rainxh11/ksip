#!/bin/sh
set -eu
compose="docker compose -p ksip-dispatch-asterisk -f lab/dispatch-asterisk/compose.yml"
cleanup() { $compose down --volumes --remove-orphans || true; }
trap cleanup EXIT INT TERM
$compose build control-init dns probe
$compose run --rm --no-deps control-init
$compose up -d dns
$compose up -d --wait a b
$compose up -d ksip
$compose run --rm --no-deps probe drain
$compose stop a
sleep 3
$compose run --rm --no-deps probe b
$compose up -d --wait a
$compose run --rm --no-deps probe drain
printf '%s\n' 'PASS two Asterisk targets, drain, confirmed dialogs and recovery'
