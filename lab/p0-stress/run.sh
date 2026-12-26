#!/bin/sh
# Runs only a committed source snapshot, with the gate itself mounted read-only.
set -eu
root=$(git rev-parse --show-toplevel)
revision=$(git rev-parse HEAD)
case $(uname -s) in
  MINGW*|MSYS*) root=$(cygpath -m "$root"); export MSYS_NO_PATHCONV=1 ;;
esac
printf 'source_revision=%s\n' "$revision"
docker run --rm --network none --cpus 2 --memory 2g \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=3 \
  -e KSIP_SOURCE_REVISION="$revision" \
  -v "$root:/repo:ro" -v ksip-registry:/cache/cargo \
  -v ksip-p0-stress-target:/cache/forge-target \
  -w /tmp ksip-dev:0.2.2 bash -euo pipefail -c '
    mkdir /tmp/ksip-source
    git -C /repo -c safe.directory=/repo archive "$KSIP_SOURCE_REVISION" | tar -xf - -C /tmp/ksip-source
    cd /tmp/ksip-source
    forge build --locked --offline -p ksip --bin ksip
    python3 /repo/scripts/p0_stress.py /cache/forge-target/debug/ksip
  '
