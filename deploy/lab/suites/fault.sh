#!/bin/sh
suite=fault
fixture=lab/faults/compose.yml
. ./deploy/lab/suites/relay-common.sh
cat > "$KSIP_LAB_OUTPUT/override.yml" <<'YAML'
services:
  ksip:
    image: ${KSIP_LAB_SERVER_IMAGE:?}
  upstream:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
  alternate:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
  capture:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
  probe:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
YAML
compose build probe
compose up -d --no-build --pull never ksip upstream alternate capture
verify_server
compose run --rm --no-deps probe
verify_results
