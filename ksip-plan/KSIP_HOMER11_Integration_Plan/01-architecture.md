# 01 — Architecture and integration

## Responsibilities

HOMER 11 is a separate capture, search and historical troubleshooting system backed by its own storage architecture. KSIP owns the wire capture and optional HEP export. Do not embed its database, upstream UI or authentication stack in the SIP host. Prometheus and OpenTelemetry provide complementary live aggregate metrics and internal causal traces. External capture agents can supplement KSIP (e.g. peer traffic outside its view), not replace native capture behind TLS/WSS.

```mermaid
flowchart LR
    U[SIP clients] <-->|SIP| K[KSIP Rust host]
    K <-->|SIP| A[Asterisk]
    K --> C[Capture hooks and privacy policy]
    C --> Q[Bounded capture queue]
    Q --> E[Native HEPv3 exporter]
    E --> H[HOMER 11 ingest]
    A -->|Optional native HEP| H
    H --> S[HOMER storage / catalog]
    S --> I[HOMER UI and API]
    K --> T[Native structured telemetry]
    T --> O[OTel Collector]
    O --> X[Trace backend]
    K --> P[Prometheus scrape]
    P --> G[Grafana / alerting]
    ADM[Optional KSIP admin] -. authorized Call-ID link .-> I
    ADM -. trace link .-> X
```

SIP signaling never requires acknowledgement from the observability pipeline. RTP remains outside WASM and is not copied by this feature. RTPEngine integration stays independent; optional RTCP or media QoS report collection uses an explicitly supported source.

## Integrate with original specification

| Original capability / milestone | Addition |
|---|---|
| P0 native SIP parser, transport, transaction and Wasmtime | Instrument decrypted/reassembled RX, serialized TX, native retransmits, transaction/effect IDs and guest trap events. Add HEP encoder in H0; disabled capture baseline. |
| P1 dispatcher, dialog, topology, SDP, RTPEngine, accounting | H1 native exporter and Asterisk call-flow assertions; redact topology/SDP; no change to media cleanup. |
| P2 registrar, auth, NAT and storage | Safe auth header redaction, flow owner/registration metadata, REGISTER capture and correlation. |
| P3 TSILO/async | Correlate deferred waits, push, REGISTER, resume, cancel/timeouts and old generation. H2. |
| P4 HA, operations | Multi-node capture IDs, bounded shutdown, retention, read-only UI integrations and rollout. H3. |
| Existing siptrace, sipdump, xlog, counters, acc mappings | Native HEP capture replaces siptrace; separate capture server replaces sipcapture. Optional dump remains independent; accounting outbox is not lossy HEP queue. |
| Existing WIT telemetry interface | Optional existing structured guest event support only; host attaches trusted scope. No new SDK. |

### Native source tree proposal

```text
crates/
  ksip-observability/
    capture.rs          # transport observation API
    correlation.rs      # event IDs and bounded associations
    policy.rs           # capture selection and privacy
    redaction.rs
    metrics.rs
  ksip-hep/
    model.rs
    encoder.rs
    transport.rs
    exporter.rs
    queue.rs
    tests/
  ksip-telemetry/        # optional separate crate; reuse existing tracing
    spans.rs
    otlp.rs
    events.rs
  ksip-transport/       # instrumentation call sites
  ksip-transaction/     # event/commit instrumentation
  ksip-deferred/        # continuation events
  ksip-config/          # typed observability config
deploy/lab/             # extend existing Compose labs
tests/observability/    # independent decoder, integration scenarios
```

Dependency direction: core protocol types may provide a small observation port/trait; transport/transactions call that port. Observability consumes immutable snapshots; never import exporter into lower-layer protocol model. Exporter consumes an owned sanitized record; no SIP transaction locks or handles in queue. Config composes services. Native telemetry is process-scoped; routing generation attached as event metadata when known.

## Event flow

```mermaid
flowchart TD
    M[Message boundary] --> F{Capture enabled / allowed / sampled?}
    F -->|No| R[Return immediately]
    F -->|Yes| B[Reserve bounded budget]
    B -->|No capacity| D[Increment drop metric and return]
    B --> S[Create and sanitize bounded copy]
    S -->|Invalid or policy failure| D
    S --> Q[Nonawait enqueue]
    Q --> R
    Q --> X[Background encode and send]
    X --> H[HEP sink]
    X -->|Failure| Y[Bounded reconnect/backoff or drop]
```

Reserve budgets before expensive allocation. Use bounded sanitize work in host hook, with no raw sensitive full payload retained in exporter queue. If policy cannot handle malformed input safely, drop payload capture and record sanitized metadata in native telemetry. Observations should not be called while holding a transaction lock if avoidable. A native exporter failure is degraded observability only, not SIP failure.

## Design scope

P0 capture valid SIP messages including UDP/TCP/TLS; WSS when transport is implemented. HEP version 3 uncompressed SIP payload only initially. TCP or UDP transport; TLS to explicitly configured receiver after validation. RTCP, HEP compression, external collector custom fields and HOMER UI API enhancements are optional, require measured compatibility. No direct audio capture, traffic recording by default, new modules, SDKs or transactional guarantee on best-effort observability.
