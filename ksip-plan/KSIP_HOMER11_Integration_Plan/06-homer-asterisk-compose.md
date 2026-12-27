# 06 — HOMER 11, Asterisk and Docker Compose integration

## 1. Release qualification before implementation

HOMER 11 has an all-in-one ingest/storage/query/coordinator and web UI, with HEPv3 interoperability. Its documentation and Docker examples may evolve independently, and some examples still indicate preview status. Select and pin a tested 11.x release/image digest from upstream; do not choose by branch name or a moving latest tag. Inspect that exact tag's examples/docker setup, configuration schema, license, HTTP health/search/auth API, local DuckLake catalog and storage paths, supported architecture, TLS/auth behavior and retention controls. Use upstream bundle as baseline, not HOMER 7 (different storage and API). Do not hardcode feature claims to untested versions.

Document the resulting compatibility manifest in target repo:
- Release tag, image digest and upstream example commit, installation commands, config path and container entrypoint.
- UDP/TCP/TLS bind addresses/ports, authentication and encryption mode, web/API endpoint, required persistent mounts.
- HEP SIP decoder mapping, Call-ID search syntax, authentication method, ingestion/visibility delay and optional RTCP mapping.
- Retention and backup settings, login bootstrap procedure, license notices, architecture and dependencies.
- Asterisk release/image, compiled modules and supported hep.conf options.
- OTel collector/backend versions and supported pipeline.

Upstream current examples differ in TCP 9060 vs 9061; some use TLS 9061. In this lab explicitly choose UDP 9060, TCP 9061, TLS disabled for isolated synthetic testing. For TLS suite explicitly configure distinct 9062, matching certificate names, with TLS enabled at receiver. These are chosen lab ports, not claims of universal defaults.

## 2. Network architecture

```mermaid
flowchart LR
    C[SIPp UAC] -->|SIP 5060| K[KSIP]
    K --> A[Asterisk 01]
    K --> B[Asterisk 02 optional]
    K -->|TCP HEP 9061| H[HOMER]
    A -->|UDP HEP 9060| H
    B -->|UDP HEP 9060| H
    K -->|OTLP 4317| O[Collector]
    O --> T[Trace backend]
    R[Test runner] --> C
    R --> K
    R --> H
    H --> V[Persistent capture storage]
    D[Operator browser] -->|localhost 8080| H
```

Extend existing KSIP lab rather than duplicating Asterisk, SIPp, Redis, RTPEngine and mock services. Use a private signaling network and a capture network with only necessary peers. Keep UI port loopback-bound; no public HEP exposure. For cluster profile, second KSIP node uses separate capture ID. Test SIP UDP/TCP/TLS and WS/WSS where core scope supports them. Media profile includes RTPEngine and SIPp RTP fixture. Push mock registers a test endpoint after event; only synthetic identities/credentials.

## 3. Compose override template

This is a proposed **override** to the actual base lab (original plan 10-testing-plan.md). It requires real base service keys, paths, and entrypoints and the qualified upstream config. Adapt after inspecting repository; do not simply run it as a standalone stack. Use upstream release's actual mount paths and startup command, populated through reviewed env file. The example assumes the existing services use default network for signaling and adds observability network. Preserve prior networks and lab resources if names differ. Compose merge behavior must be verified with docker compose config.

```yaml
services:
  ksip:
    networks:
      default: {}
      observe: {}
    # Base lab must mount config with observability.hep.enabled=true,
    # capture.enabled=true, destination=homer:9061, transport=tcp.
    # Override only existing config file reference per real KSIP CLI.

  asterisk-01:
    networks:
      default: {}
      observe: {}
    # Include hep.conf in existing Asterisk configuration mount.

  homer:
    image: "${HOMER_IMAGE:?Set pinned HOMER 11 image digest}"
    volumes:
      - "./homer/homer.json:${HOMER_CONFIG_PATH:?Set qualified config path}:ro"
      - "homer-data:${HOMER_DATA_PATH:?Set qualified data path}"
    ports:
      - "127.0.0.1:8080:8080"
    expose:
      - "9060/udp"
      - "9061/tcp"
    networks:
      observe: {}
    # Add exact command/entrypoint and healthcheck from qualified image.
    # If catalog/settings use additional paths, mount them explicitly.

  otel-collector:
    image: "${OTEL_IMAGE:?Set pinned Collector image digest}"
    command: ["--config=/etc/otelcol/config.yaml"]
    volumes:
      - "./otel/collector.yaml:/etc/otelcol/config.yaml:ro"
    expose: ["4317", "4318"]
    networks:
      observe: {}

  test-runner:
    networks:
      default: {}
      observe: {}

networks:
  observe:
    internal: true

volumes:
  homer-data:
```

If trace backend, Prometheus/Grafana or object storage are included, add pinned services with appropriate private networks/persistent volumes. Some images require extra writable directories, explicit config command, certificate/secret mounts, or catalog/settings DB; qualify and adapt. Do not mount actual customer configs; bootstrap HOMER storage and replace default credentials following upstream docs. Use health checks from verified image tooling or test runner polling, not invented paths or assume curl exists in the container. The core must not have dependency requiring healthy HOMER to start. No host privileged network capture needed. HEP auth/TLS optional lab test separate; production network and auth mandatory as appropriate.

HOMER config: copy the pinned tag's upstream all-in-one configuration example into lab/homer/homer.json, preserve required storage/coordinator keys; explicitly set UDP and TCP receiver enabled/ports as above, HTTP UI 8080, data/catalog volume path, API auth and retention according to qualified schema. For TLS choose unique port and configure certificates/validation; don't assert collector uses auth chunk without verification. Validate configuration with upstream binary or actual startup logs. Avoid enabling optional internet receivers. Use secrets env/mounted file supported by release, never committed defaults.

## 4. Asterisk integration

Build or pin an Asterisk image including res_hep, res_hep_pjsip and optionally res_hep_rtcp. Validate upstream hep.conf.sample for exact selected release, module availability and DNS support; if capture_address does not accept Compose hostname, render numeric resolved collector IP at startup or use stable internal address under documented network. Use native Asterisk HEP for independent capture point, not external mirror.

Example lab hep.conf (based on upstream sample; validate with deployed version):
```ini
[general]
enabled = yes
capture_address = homer:9060
capture_id = 2001
uuid_type = call-id
; capture_password = <injected synthetic test value if configured>
```

Second Asterisk node has capture_id 2002. With separate B2BUA dialogs, Call-ID may differ. Asterisk native resource uses HEP for SIP; res_hep_rtcp only if tested and enabled. Check actual loaded modules via Asterisk CLI (module show like res_hep); inspect logs and collector packets. Configure existing PJSIP endpoints/trunks and dialplan to answer, ring, busy, reject, early media and timeouts. Use synthetic REGISTER and digest auth scenarios, verified contact/route behavior. Test real bidirectional media separate from HEP; avoid raw audio capture.

### Optional RTCP

Capture RTCP from Asterisk native HEP exporter or supported media relay telemetry, only if release and HOMER mappings support it. HEP protocol type 5 is RTCP, but payload representation (e.g. JSON reports), association fields and UI interpretation must be verified with selected exporter and collector. Do not send raw RTP or assume KSIP sees RTCP when media bypasses signaling. Verify known generated RTCP report with source identity, correlation and expected metrics; compare independent fixture. No QoS claim when RTCP unavailable.

## 5. Runner and actual acceptance

Proposed target repository layout:
```text
deploy/lab/
  compose.yaml
  compose.observability.yaml
  homer/{homer.json,qualification.md}
  otel/collector.yaml
  asterisk/hep.conf
  run-tests.sh
tests/observability/
  hep-golden/
  integration/
  fault/
  performance/
```

Implement commands in target repo (not executed here):
```bash
docker compose -f deploy/lab/compose.yaml -f deploy/lab/compose.observability.yaml config
docker compose -f deploy/lab/compose.yaml -f deploy/lab/compose.observability.yaml up -d --build
# Wait for actual service readiness using verified probes.
docker compose -f deploy/lab/compose.yaml -f deploy/lab/compose.observability.yaml run --rm test-runner --suite homer
# Collect sanitized logs, test status and evidence before teardown.
docker compose -f deploy/lab/compose.yaml -f deploy/lab/compose.observability.yaml down
```

Use unique Compose project per CI run; volumes are disposable only in isolated CI, never delete production volumes. Run SIPp known Call-ID scenario: INVITE -> provisional -> 200 -> ACK -> BYE/200; assert both KSIP ingress/egress captures and Asterisk observation with distinct capture IDs, expected endpoints and methods. Wait bounded time for actual HOMER API search (may be asynchronous) and assert expected call records and UI flow in manual smoke test. Use independent HEP mock for strict byte/count tests; collector may group duplicates/index asynchronously. Stop HOMER while sending calls, restart, assert calls still work and exporter counters recover/drop explicitly. Test Asterisk native exporter alone as control, then KSIP alone, then both. Test REGISTER separately, deferred and reload follow previous plan. Use selected HOMER documented CLI/API (version specific, do not scrape UI to substitute for test API).
