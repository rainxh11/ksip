#!/bin/sh
suite=media
fixture=lab/media/compose.yml
. ./deploy/lab/suites/relay-common.sh
cat > "$KSIP_LAB_OUTPUT/override.yml" <<'YAML'
services:
  ksip:
    image: ${KSIP_LAB_SERVER_IMAGE:?}
  rtpengine:
    image: ${relay_image:?}
  asterisk:
    image: ${pbx_image:?}
  capture-relay:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
  capture-sip:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
  probe:
    image: ${probe_image:?}
    volumes: ["${KSIP_LAB_OUTPUT:?}/evidence:/artifacts"]
YAML
compose build rtpengine asterisk probe
compose up -d --no-build --pull never rtpengine asterisk capture-relay capture-sip ksip
verify_server
compose run --rm --no-deps --entrypoint python3 probe /fixtures/ng_smoke.py
compose run --rm --no-deps probe
verify_results
