# 10 — Roadmap and acceptance testing

## N0 — Qualification and architecture inventory

- [ ] Read existing KSIP Module Replacement and HOMER plans, source and current runtime/ABI/config/tests. Map changes; preserve existing working behavior.
- [ ] Pin Wasmtime, matching WASI/HTTP crates and feature sets; document 0.2/0.3 support, artifact import/export validation, direct policy hooks, resource limits/cancellation.
- [ ] Decide direct DNS/address enforcement, HTTP send interception, scope/tenant model, secret and network trust boundaries. Disable unsupported enforcement.
- [ ] Prove minimal test component imports and runtime invocation (no SDK projects); verify original SIP baseline.
- [ ] Specify schema migration and profile defaults, external test fixture versions.

**Gate:** tested baseline and documented qualified API, no ambient network or false library claims.

## N1 — Standard direct networking (original P0/P1 extension)

- [ ] Scoped Store context with WASI HTTP, TCP, DNS and I/O under explicit policy; denied defaults, no unrestricted network.
- [ ] Validate actual operation/destination, DNS and HTTP authority/dial/redirect constraints, quotas, resource teardown. Enforce transport and TLS expectations.
- [ ] Native async embedding for supported imports; event ownership, cancellation and separate execution/deadline limits.
- [ ] Real HTTP direct test, TCP echo plus Redis and Postgres protocol/compatible-library fixture (document exact support), denied targets, resource and timeout.
- [ ] Optional UDP left disabled until N4 enforcement proven.

**Gate:** real authorized direct operations succeed and denied ones never reach target; core timers/CANCEL unaffected by slow external I/O; resource accounting verified; raw socket opaque effects marked conservatively.

## N2 — Optional shared managed services (original P2/P3)

- [ ] Define versioned WIT managed capabilities, validate actual bindings and fixture. Typed common result/errors and named pool registry.
- [ ] Native async HTTP/SQL(PostgreSQL)/Redis clients with scopes, credentials, pools, deadline/acquire/bytes, TLS and parameter/ACL policies.
- [ ] Minimal typed SQL query/execute, Redis get/set/delete/increment, HTTP bounded requests/responses; no arbitrary unbounded DB operations.
- [ ] Direct vs managed examples with actual synthetic services, Asterisk/SIPp fixture paths; connection budget and cancellation tests.
- [ ] Effect classes, intent/attempt/unknown handling and bounded safe fallback for direct and managed paths.

**Gate:** real managed operations work, secrets do not enter guest, pool shared only compatible scope, no duplicate effects from trap/retransmit, native SIP outcome accurate.

## N3 — Continuations, generation-safe lifecycle, observability (original P3 and HOMER extension)

- [ ] Integrate bounded external job intents into existing deferred manager, explicit continuation, completion/revision/owner and cancellation.
- [ ] Pin generation/config; compatible pool reuse, distinct epoch on changes, resource release, revocation, invalid reload and rollback.
- [ ] Correlate native operation spans with SIP and trace IDs; update telemetry and metrics, HEP unaffected. Test HOMER/OTel outage.
- [ ] Full failure injection, hot swap with live access/deferred calls, independent effect counters and late-result suppression.
- [ ] Publish Compose lab profile, verified acceptance report and operational policy docs.

**Gate:** deferred job releases Store, compatible old generation resumes, new requests newer generation; cancellation and unknown writes recover safely; all resource cleanup and observer independence asserted.

## N4 — Optional adapters, scale and hardening (original P4+)

- [ ] Qualified UDP profile only if every destination/use/receive constraint and quota verified.
- [ ] Optional 0.3 Component Model async ABI or additional library toolchains only after compatibility conformance, no SDK additions.
- [ ] Broker publish/subscriptions/other DB adapters only when requested, bounded durable job semantics where necessary.
- [ ] Cluster owner/event routing, separate connection ownership and failure model if existing KSIP cluster supports it.
- [ ] TLS/credential rotation and canary rollout, capacity benchmarks, multi-tenant enforcement, fault/soak tests.

**Gate:** actual feature matrix and performance baseline; optional features not supported if untested.

## Test matrix

For each mandatory ID report fixture version, actual commands, assertions, pass/fail/skip and evidence. Test native code, ABI fixtures, real server interoperability and faults. A successful archive/Compose/template check is not implementation validation. Use deterministic barriers/virtual clock for races, bounded timeouts for real integration.

### ABI and direct networking

| ID | Scenario | Assertions |
|---|---|---|
| ABI-01 | Compatible pinned component imports | Correct runtime loads, no unsupported import assumption. |
| ABI-02 | Unsupported WASI/component version or denied module | Reject candidate without changing active generation. |
| ABI-03 | No network profile | No DNS/connect/http/UDP ambient access, imports/ops rejected appropriately. |
| ABI-04 | Async import suspends | Host executor not blocked, Store retained correctly, no unsafe reuse. |
| ABI-05 | Guest CPU loop/memory growth/resources | Fuel/epoch/memory/quota interrupt, unrelated SIP works. |
| ABI-06 | Trap/cancel with handles/futures | All resources reclaimed or quarantined, bounded outstanding work. |
| NET-01 | Standard WASI HTTP successful GET | Actual allowed endpoint result, status/body, correct deadline/trace. |
| NET-02 | Direct TCP echo | Authorized IP/port, partial reads/writes/stream shutdown correct. |
| NET-03 | Direct TCP Redis | Real authorized protocol set/get and result, remote ACL enforced. |
| NET-04 | Direct TCP PostgreSQL | Real handshake/auth/query parameter/result with qualified fixture; library qualification independent. |
| NET-05 | DNS allowed name | Approved resolver result, only permitted address/port connected. |
| NET-06 | DNS disallowed query / rebinding | No unauthorized query if restricted profile or profile not enabled; no connect to denied changed IP. |
| NET-07 | Raw literal IP/port mismatch | Actual destination denial, denied-target received no bytes/connection. |
| NET-08 | IPv4-mapped IPv6 / link-local/loopback/metadata/admin | Normalized denial, no egress bypass. |
| NET-09 | HTTP redirect and Host/authority mismatch | Denied by policy, credentials never sent to denied origin. |
| NET-10 | HTTP-only profile tries raw TCP | Can't bypass method/path restrictions. |
| NET-11 | Proxy/CONNECT/upgrade/inherited env | Denied absent explicit scope, no ambient proxy. |
| NET-12 | Guest bind/listen/accept or UDP disabled | Denied, outbound legitimate ephemeral bind still works. |
| NET-13 | TLS valid/invalid cert or hostname | Qualified path enforces required trust, no plaintext downgrade. |
| NET-14 | Oversize/slow streaming response | Byte/deadline limit, close/release, no unbounded result. |
| NET-15 | Connection/DNS/byte/handle limit under load | Typed failure, all permits settle, fairness to other apps. |
| NET-16 | Optional UDP connected/unconnected destinations | Every destination scoped, quota and receive validation; skip only if feature disabled. |

### Managed services

| ID | Scenario | Assertions |
|---|---|---|
| SVC-01 | HTTP named service | Correct origin/path, privileged auth attached by host, not exposed to guest. |
| SVC-02 | HTTP 4xx/5xx / timeout / redirect | Typed status vs transport error, correct deadline and safe retry. |
| SVC-03 | PostgreSQL named query | Actual bound parameters, correct row types/NULL/decimal, no injection. |
| SVC-04 | SQL unauthorized operation/principal | DB role/ACL and host query policy deny, no cross-tenant result. |
| SVC-05 | SQL row/byte/statement/acquire/lock limits | Bounded result and wait; canceled/dirty connection not reused. |
| SVC-06 | SQL short transaction success/failure/cancel | If exposed, rollback open on failure, committed retained, no cross-invocation handle. |
| SVC-07 | Redis get/set/delete/TTL | Actual values and expiry, correct namespace and caps. |
| SVC-08 | Redis INCR concurrency | Atomic remote behavior, no implicit repeated increment on uncertain timeout. |
| SVC-09 | Redis wrong key namespace/forbidden command | Host + remote ACL enforcement; registrar data inaccessible. |
| SVC-10 | Redis cluster redirect unapproved | Deny rather than follow arbitrary target, optional cluster scope. |
| SVC-11 | Shared pool across many invocations | Connection count bounded by actual compatible pool, no secret in guest. |
| SVC-12 | Pool acquire saturation / service outage | Bounded queue/deadline, other services/tenants unaffected. |
| SVC-13 | Foreign service handle / wrong tenant | Deny every access, no pooling state/credential confusion. |
| SVC-14 | Result/driver diagnostic redaction | Synthetic sentinel credentials/values absent in errors, traces and logs. |

### SIP lifecycle and defer

| ID | Scenario | Assertions |
|---|---|---|
| SIPIO-01 | INVITE with direct REST allow/deny | Actual service result drives legal SIP signaling, Asterisk call setup/teardown. |
| SIPIO-02 | INVITE with managed PostgreSQL/Redis | Correct routing decision, actual DB/cache state. |
| SIPIO-03 | Slow HTTP while unrelated calls flow | Host protocol/timers responsive, queue/Store limits, no blocking native worker. |
| SIPIO-04 | Retransmitted INVITE while awaiting | Same transaction, no duplicate I/O intent. |
| SIPIO-05 | CANCEL during active async call | Native cancel correct, cancel/late result cleanup, no late forward. |
| SIPIO-06 | Deadline earlier than service cap | Clamped effective timeout, legal response/cleanup, no new operation. |
| SIPIO-07 | Explicit defer job then result | Store released, bounded host wait and typed completion, fresh invocation. |
| SIPIO-08 | Cancellation before deferred job attempt | Suppress start, no external effect. |
| SIPIO-09 | Completion after CANCEL/timeout | Late result marked/dropped, no revival. |
| SIPIO-10 | Duplicate completion event | One legally committed resume, dedupe by owner/operation. |
| SIPIO-11 | Deferred registration / TSILO | Original pinned policy, native late forking semantics correct, no retained guest socket. |
| SIPIO-12 | Existing sibling branch answers | No prohibited late new branch, native late valid 2xx handling preserved. |

### Effects, fallback and hot reload

| ID | Scenario | Assertions |
|---|---|---|
| EFF-01 | Trap before any effect | Staged changes discarded, compatible fallback permitted once. |
| EFF-02 | Direct TCP exchange then trap | Potential effect marker prevents blind re-execution even if no SIP sent. |
| EFF-03 | REST reservation commit then disconnect | Unknown outcome recorded, no auto double charge; stable provider key/status reconciliation. |
| EFF-04 | SQL commit before guest trap | Row persists once, no replay on original fallback. |
| EFF-05 | Redis write ambiguous timeout | No blind INCR replay, uncertain status. |
| EFF-06 | Verified rejected/never attempted operation | Safe pre-effect policy only if no other risk markers. |
| EFF-07 | Native branch already sent then failure | Recovery uses current transaction, no original INVITE re-forward. |
| REL-01 | Hot swap during direct async call | Old Store/gen survives bounded wait; new requests use new gen; resource cleanup. |
| REL-02 | Hot swap during deferred job | Resume original compatible generation with fresh handles, no Store retention. |
| REL-03 | Same compatible service config across gens | Pool safely reused within trust scope. |
| REL-04 | Credential/endpoint/config changes | Separate pool epoch, drain old/deny revoked, no cross-trust rerouting. |
| REL-05 | Revocation while old generation pinned | Current security ceiling applied; canceled resources/unknown outcomes tracked. |
| REL-06 | Invalid candidate ABI/config | Preserve active pointer; no partially published profile. |
| REL-07 | Repeated reload/rollback + long waits | Generation/pool/store pins bounded; no unsafe old-state migration; no leaked resources. |
| REL-08 | Process/node restart optional cluster | Stale epoch rejected; report loss of live Store/TCP/transaction, durable effects reconciled. |

### Observability, capacity and operations

| ID | Scenario | Assertions |
|---|---|---|
| OBS-IO-01 | Real SIP and external operation trace | HEP actual signaling only; OTel network/managed span linked to Call-ID/transaction/generation. |
| OBS-IO-02 | Direct encrypted protocol | Transport metadata only, no invented SQL/business operation. |
| OBS-IO-03 | Homer/OTel unavailable | SIP and external calls independent, bounded telemetry loss. |
| OBS-IO-04 | Slow or failed external service under load | p95/p99/CPS/CPU/RSS, timer delay, suspended Store counts and quotas reported. |
| OBS-IO-05 | Direct versus native pool benchmark | Comparable workload, actual connections, cold/warm latency, no invented speed advantage. |
| OBS-IO-06 | Credentials and URI/body sentinels | No sensitive payload in default traces/metrics/logs; no high-cardinality labels. |
| OBS-IO-07 | Mixed tenant load and malicious guest quota | Fair admission; no cross-tenant access, bounded memory. |
| OBS-IO-08 | Graceful drain / shutdown while service hung | Deadline, bounded cancellation, socket/pool/Store cleanup and effect status. |
| OBS-IO-09 | Compose/reference regression | Existing basic Asterisk/SIPp and HOMER suites pass for supported scope. |

## Completion checklist

- Actual Rust source, WIT contract and config schema validated; standard WASI compatibility manifest and test-only components.
- Unit/property/fuzz tests where appropriate, actual direct and managed external protocols, security negative tests, race barriers, SIPp/Asterisk integration, reload/failure tests run and reported.
- Docker Compose files pinned and tested in real repository; synthetic data/secret handling; no unapproved outbound connections.
- Performance baseline with reproducible hardware/profile/results; documented limits, failure policies and explicit unsupported drivers/features.
- Operational docs, audit/revocation, effect reconciliation, transaction/instance cleanup, migration and rollback.
- No new language-specific SDKs, custom routing DSL, unrestricted native module loader, unbounded network or false parity claims.
