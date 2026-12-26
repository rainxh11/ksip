#!/bin/sh
set -eu
export KSIP_REFERENCE_SERVER_IMAGE="$KSIP_LAB_SERVER_IMAGE"
export KSIP_REFERENCE_COMPONENT="$PWD/artifacts/proxy.wasm"
export KSIP_REFERENCE_OUTPUT_ROOT="$KSIP_LAB_OUTPUT"
sh lab/reference/run.sh
