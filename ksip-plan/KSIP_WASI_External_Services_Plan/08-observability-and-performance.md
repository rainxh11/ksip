# 08 — Observability, HOMER correlation and performance

## 1. Integrate with native telemetry

Keep HOMER 11 as native HEPv3 for observed SIP traffic (existing addendum). External HTTP/SQL/Redis, DNS and WASM runtime waits are internal OTel traces/metrics, not fake SIP messages. Bind observation/call/transaction/branch/dialog IDs, routing generation, tenant scope, invocation, continuation and operation/effect IDs in trusted host context. A direct socket call cannot automatically reveal SQL statement/Redis command/business protocol; report transport-level timing/bytes/endpoint policy ID. Standard WASI HTTP mediated by host can report sanitized method/status/phase. Managed services know query ID, cache operation category, service name and result. Guest may emit bounded structured logs via existing telemetry capability, but host attaches scoped identifiers and redaction. Do not trace raw payload/credentials by default.

```mermaid
flowchart LR
  S[Native SIP RX/TX] --> H[HEP / HOMER]
  S --> O[Host transaction trace]
  W[Routing invocation] --> O
  D[WASI DNS/TCP/HTTP] --> O
  M[Managed service operations] --> O
  J[Deferred job / resume] --> O
  O --> C[OTLP Collector]
  C --> B[Trace backend]
  O --> P[Prometheus metrics]
  H -. authorized Call-ID lookup .-> B
```

Trace linkage is explicit authorized mapping, not automatic HOMER timeline merge. Registration may have different Call-ID; use causal span links for deferred wait/job and related registration. Separate host receive/send telemetry from observed SIP HEP records; don't record a planned branch as sent. Track service attempt/confirmed/unknown separately from socket write success. Use monotonic durations, wall capture time; retain existing redaction, tenant isolation, drop accounting. OTel export best-effort and bounded; don't block SIP workers when collector/HOMER down. No high-cardinality call/tenant/user/query keys in metrics labels. Per-tenant quota observations may be admin-scoped rather than global labels.

### Spans and metrics

| Signal | Meaning |
|---|---|
| ksip.wasm.invoke | CPU/active time if measurable, total elapsed, wait, generation, outcome/trap |
| ksip.wasi.dns/connect/read/write | Authorized rule ID, protocol/use, bytes, duration, denied/timeout/unknown |
| ksip.wasi.http | Method class, endpoint ID, status class, redirect/timeout, bytes |
| ksip.service.acquire | Named service type, queue wait, quota, pool utilization |
| ksip.service.operation | Service/authorized query or operation ID (bounded configured categories), result, deadline, effect class |
| ksip.defer.operation | Wait owner/correlation, job start/complete, cancel/late result and pinned generation |
| ksip.effect.reconcile | Intent/unknown/reconciled, safe diagnostic code |
| ksip.routing.fallback | Pre-effect/unsafe-effects-denied/compatible recovery outcome |

Suggested metric names (adapt repo): ksip_io_operations_total, ksip_io_denied_total, ksip_io_timeouts_total, ksip_io_unknown_effects_total, ksip_io_bytes_total, ksip_io_duration_seconds, ksip_io_pending, ksip_wasm_suspended, ksip_wasm_retained_bytes, ksip_direct_open_sockets, ksip_pool_active, ksip_pool_idle, ksip_pool_waiters, ksip_pool_acquire_seconds, ksip_deferred_jobs, ksip_io_late_results_total, ksip_wasm_traps_total, ksip_sip_timer_lateness_seconds, ksip_telemetry_dropped_total. Use counters/gauges/histograms appropriately; bounded labels by service type/rule/status, not arbitrary destinations/queries/ids. Alert on saturation, growing pending jobs or generations, repeated denied attempts, egress anomalies, unknown writes, timer lateness, service unavailability, telemetry loss. No secret or raw body in logs.

## 2. Capacity examples

Guest pools are typically per Store or library runtime (not all guests retain a pool). Illustrative: 32 instances × 10 connections/instance = up to 320 direct connections; one shared native pool of size 10 = up to 10 for the same compatible service scope (additional tenants/epochs create additional pools). Native pool can save connection establishment and credentials overhead; actual concurrency/latency must be measured. External connection proxy can reduce server-side connections for compatible clients but doesn't magically share guest handles.

Concurrency estimate (Little's law steady-state): external wait in-flight ≈ arrival rate × mean duration. At 100 calls/s × 0.5 s HTTP wait ≈ 50 waiting invocations (assuming one operation per call, no retries). 50 Stores × 64 MiB worst per-instance limit = 3.125 GiB; actual usage may lower, but memory and concurrent Store quota needed. Long native continuation releases guest memory, still retains native transaction/job state and bounded result. If each call does 3 operations, arrival rate of operations may be 300/s; parallel calls and service queue change wait/retention. Never assume pool size equals throughput: service latency and concurrency cap determine saturation. Bound deadlines/queue and reduce concurrency or use approved cached/pure policy.

Measure direct vs managed:
- Warm/cold direct TCP/TLS establishment, guest driver parsing and connection churn.
- Standard WASI HTTP host implementation pooling behavior (do not assume per-instance pooling or shared pooling; qualify).
- Native pooled HTTP/PostgreSQL/Redis acquire, queue, query and result serialization overhead.
- Component boundary crossings/copy costs, guest memory, CPU vs suspended wait, socket handles.
- Native SIP CPS, transaction timer delay, INVITE-to-response percentiles, CANCEL latency, unrelated calls while service slow.
- HTTP/SQL/Redis service resource utilization, active connections, timeouts/unknown outcomes, retransmissions/effect dedupe.
- Trace overhead enabled/disabled and outage; HOMER capture independence.

Benchmark with same hardware, versions, release build, workload, synthetic row sizes and TLS/network conditions; warm up and repeat, report p50/p95/p99, memory/CPU and error/drop rates. Test direct and managed independently and mixed path. Choose agreed baseline and product SLA; illustrative gates: no network-dependent blocking of native protocol/timers, no leaks or unbounded queues, nominal throughput target ≥90% of comparable baseline with same business I/O and p99 within agreed budget, all failure paths bounded by deadline tolerance. Do not compare no-I/O latency to real 500 ms API as if framework overhead. Report observed external service latency separately. No performance claim without tests.

## 3. Fault testing

Use mock service delay/drop/large payload/redirect, PostgreSQL locks/sleep and connection limits, Redis latency/drop/unknown write, malformed replies, denied endpoints. Induce slow and blackholed network under concurrent SIP load; verify native CANCEL and retransmissions still handled, no runaway suspended Store count or socket leak. Restart/reload endpoints while pending, revoke permission, test generation drain. Confirm HEP still records real traffic when managed operation traps or OTel fails. Inspect sanitized traces and logs for absence of synthetic secret values. Use actual capture and test receiver/metrics rather than only timing logs.
