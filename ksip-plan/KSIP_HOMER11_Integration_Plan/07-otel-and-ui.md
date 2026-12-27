# 07 — OpenTelemetry, Prometheus and HOMER UI

## 1. Separation of signals

HOMER specializes in captured SIP history, message inspection and call flow. OTel spans express application and native causality (WASM execution, queued continuations, I/O, native timers, media control). Prometheus metrics represent aggregate engine and exporter health. Durable CDR and accounting remain separate because HEP/OTel can drop. The combined timeline is an enhancement, not guaranteed by HOMER out of box. HOMER 11 docs list OTLP protocol mappings; evaluate direct OTLP ingest only after testing pinned release. Baseline uses standard OTel Collector and independent backend; no dependency on HOMER internals.

## 2. Span and attribute specification

Use tracing/OTel native Rust integration, instrument async task context safely (do not hold thread-local entered span across await incorrectly). Relate native incoming transaction to branch children and service spans; don't keep one live guest span open across long wait. End invocation span when guest returns defer and create new resume span linked to prior context. Include trusted resource service.name/instance ID/node and generation per event not global resource when mixed versions. Preserve trace context metadata in bounded native transaction/continuation registry; do not expose arbitrary caller-supplied trace context as trusted authorization and avoid injecting SIP headers solely for telemetry.

| Span/Event | Recommended attributes |
|---|---|
| sip.ingress / sip.egress | observation ID, method/status, transport, direction, allowed endpoint metadata |
| sip.transaction / branch | internal IDs, allowed Call-ID or alias, branch result, effect state |
| ksip.wasm.invoke | generation, callback, outcome, trap class, elapsed/fuel if available |
| ksip.deferred.wait / resume | wait ID, trigger type, expiry, linked registrar commit and previous invocation |
| ksip.registrar.commit | binding revision, owner; privacy-safe reference |
| ksip.external.http/sql | authorized service name, result, elapsed; not URL credentials/query text/payload |
| ksip.media.control | relay pool, session/branch, operation and result |
| ksip.generation | publish/drain/rollback, config/artifact digest |
| ksip.hep.export | batch count/bytes, queue delay, outcome; sample heavily, avoid recursive capture |
 
Attributes under ksip.* are custom and versioned, not claimed OTel standardized SIP conventions. Tenant and Call-ID attributes privacy controlled; do not expose phone number or identifiers as metric labels. Use trace links for REGISTER causing multiple waits and resume callbacks (many-to-many causality); use monotonic durations and wall time for searchable timeline. Trace sampling independent of HEP sampling but use consistent strategy where possible; operator should see missing trace reason. Bound span event/attribute counts, OTel batch queue size, export deadline and memory; collector failure doesn't stall calls. Avoid trace exporter self-instrumentation recursion.

## 3. Collector template

Standard OTLP/gRPC port 4317; OTLP/HTTP 4318. This debug-only collector configuration skeleton is to validate ingestion in isolated synthetic lab; confirm processor/exporter names against selected Collector image. Do not print real subscriber data. For durable trace UI add qualified backend (e.g. Tempo or Jaeger) and OTLP exporter; use authentication/TLS and persistent storage.

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318
processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 256
    spike_limit_mib: 64
  batch: {}
exporters:
  debug:
    verbosity: basic
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [debug]
```

For automated trace assertions use test OTLP receiver or configured backend query rather than relying on debug textual logs alone. Add logs/metrics pipeline only when required and verify signal schemas. Collector state independent of HEP exporter; apply backpressure only to bounded telemetry buffers, not SIP. For production, replace debug exporter, set queue/retry limits and resource alerts; restrict endpoints to trusted network, authenticate where needed.

## 4. Prometheus metrics contract

Names illustrative; follow repo conventions. Counters monotonic; gauges track retained resources; histogram seconds per standard conventions. Bounded enums for labels, no Call-ID, trace_id, AoR, user, IP, full URL or unbounded generation label.

| Metric | Type | Labels / meaning |
|---|---|---|
| ksip_capture_observations_total | Counter | direction, transport; eligible observation attempts with documented stage |
| ksip_capture_filtered_total | Counter | policy, sample, method, disabled (disabled counter optional fast path) |
| ksip_capture_dropped_total | Counter | oversize, queue_full, byte_budget, redaction, malformed, stale, shutdown, reconfigure |
| ksip_hep_frames_sent_total | Counter | transport; local send completed not collector persistence |
| ksip_hep_frames_uncertain_total | Counter | timeout, partial_write, disconnect |
| ksip_hep_encode_errors_total | Counter | bounded category |
| ksip_hep_export_errors_total | Counter | timeout, dns, tls, connection, io |
| ksip_hep_queue_events / bytes | Gauge | retained count/bytes including defined in-flight budget |
| ksip_hep_queue_age_seconds | Gauge | oldest admitted pending record |
| ksip_hep_connected | Gauge | stream exporter connected, not index-ready |
| ksip_hep_reconnects_total | Counter | attempted/recovered according to definition |
| ksip_hep_export_duration_seconds | Histogram | export operation elapsed |
| ksip_capture_hook_duration_seconds | Histogram | sampled timing overhead, no costly per-event metrics if disabled |
| ksip_otel_dropped_total | Counter | queue, policy, timeout |
| ksip_transactions_active / deferred_active | Gauge | native lifecycles from prior plan |
| ksip_wasm_traps_total | Counter | bounded handler/error kind |
| ksip_sip_processing_duration_seconds | Histogram | method class / status class if appropriate |

Alert on sustained nonzero capture drops, rising queue byte ratio, exporter disconnect or queue age, ingest lag, HOMER disk/catalog health, trace export failures and SIP latency separately. Ensure capture outage not tied to primary process liveness. Document metric definitions and conservation at each queue transition to avoid double-counting filtered vs dropped.

## 5. HOMER UI integration

Use upstream UI as deployed. Read-only deep link from future KSIP admin for authorized operator with Call-ID and bounded timestamp window. According to HOMER 11 URL search documentation, the flat form uses:
```text
https://homer.example.internal/?call_id=example%40lab.invalid&from=1700000000000&to=1700003600000#dashboard
```

Time fields are epoch milliseconds, Call-ID URL-encoded; default call profile; verify registration profile and actual pinned query mapping. This link assumes user can log into HOMER and is authorized for that scope. Build URL through standard URL encoder and configured trusted origin only; prevent open redirects, no token/password query params; data may appear in browser history. A Call-ID is not an authorization grant. If tenant isolation cannot be proven, don't expose links to untrusted users. Search via documented POST /api/v4/transactions/search may be used for tests/optional admin backend; exact request/response and auth must be qualified. For test fixture use proto_type=1, event_type=call, call_id and bounded timestamp from/to in ms, limit; check pinned mappings. Do not directly query HOMER's internal catalog for routine UI behavior. Upstream supports server-created view links in some releases; don't enable unauthenticated share/export or static token links by default. Use authorized backend only, no long-lived credential in browser.

Roadmap:
- H1 link-free use upstream UI and verify search plus ladder.
- H2 add protected call-to-trace lookup or operator CLI output mapping authorized Call-ID/time to trace context; independent trace backend. For deferred registration relation link explicit separate SIP Call-ID.
- H3 optional existing KSIP admin action "View SIP Trace", open HOMER, link internal trace, optional read-only search proxy enforcing tenant/operator access. No new UI clone, no embedded HOMER UI code or language SDK. Combined timeline only if separately specified and tested; merge real captured observations and native events with timestamps/source labels; show gaps, filters, time skew, and failed vs committed sends accurately.
