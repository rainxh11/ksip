#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
case "$(uname -s)" in MSYS*|MINGW*) root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd -W); export MSYS_NO_PATHCONV=1;; esac
for image in ksip:homer-lab ksip-dev:0.2.2 ksip-rtpengine:mr26.1.1.9; do
  docker image inspect "$image" >/dev/null
done
[ -f "$root/artifacts/proxy.wasm" ] || { echo 'missing artifacts/proxy.wasm' >&2; exit 2; }
project="ksip-observe-media-$$"
cleanup() { docker compose -p "$project" -f "$root/lab/observe-media/compose.yml" down --remove-orphans >/dev/null 2>&1 || :; }
trap cleanup EXIT INT TERM
docker compose -p "$project" -f "$root/lab/observe-media/compose.yml" config -q
docker compose -p "$project" -f "$root/lab/observe-media/compose.yml" up --no-build --pull never --abort-on-container-exit --exit-code-from probe --attach probe
