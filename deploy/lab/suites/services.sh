#!/bin/sh
suite=services
fixture=lab/services/compose.yml
. ./deploy/lab/suites/relay-common.sh
cat > "$KSIP_LAB_OUTPUT/override.yml" <<'YAML'
services:
  ksip:
    image: ${KSIP_LAB_SERVER_IMAGE:?}
  rest: &tools
    image: ${probe_image:?}
  postgres-adapter: *tools
  mariadb-adapter: *tools
  upstream: *tools
  capture: &output
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
  probe: *output
YAML
compose build probe
compose up -d --no-build --wait --wait-timeout 120 rest postgres-adapter mariadb-adapter
. ./lab/services/verify-adapters.sh
compose up -d --no-build --pull never --wait --wait-timeout 120 ksip upstream capture
verify_server
compose run --rm --no-deps probe
verify_results
