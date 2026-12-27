# 08 — Implementation roadmap and acceptance tests

## H0 — Compatibility and core encoder (early original P0)

- [ ] Inventory existing observability, transport, transaction, config, test and runtime crates.
- [ ] Qualify pinned HOMER version and actual upstream config, framing/ports, license, mappings and API. Asterisk release/module availability. Record manifest.
- [ ] Define native immutable observation envelope and HEP record; capture disabled default; choose safe boundary hooks.
- [ ] Write deterministic HEPv3 encoder with independent golden tests; IPv4/IPv6, time, length and errors.
- [ ] Add capture policy selection, structured redaction and nonblocking bounded admission tests.
- [ ] Add minimal test receiver and independent decode; wire hooks for native SIP RX/TX including retransmissions.
- [ ] Test no changes to wire SIP or routing when capture disabled/enabled.

**Gate:** Independent decoder verifies frames, invalid/overflow cases rejected, core SIP tests unchanged, capture never waits on sink. No new WIT imports or SDK work.

## H1 — Exporter and real HOMER + Asterisk (original P0/P1)

- [ ] TCP and UDP configurable adapters; bounded writes, reconnect, loss accounting, age/byte quotas, shutdown.
- [ ] Strict TOML config validation, isolated optional worker and metrics.
- [ ] Extend existing Compose lab using actual HOMER 11 image digest and qualified config with storage/auth.
- [ ] Configure Asterisk res_hep/res_hep_pjsip, separate IDs, control vs KSIP capture.
- [ ] SIPp call, OPTIONS, REGISTER (when registrar available), fork/failover scenarios. Verify native HEP, API search/ladder, no fabricated events.
- [ ] Collector down/slow/restart, capture overhead and disabled fast path.
- [ ] Sanitize captures and operational access; no public ingest/UI ports.

**Gate:** Real synthetic call works; independent frames and HOMER stored/searchable records show actual SIP messages; Asterisk observations correlate as appropriate; outage doesn't fail calls; counters and queue bounded. Record actual test evidence.

## H2 — Correlation, reload, TLS, OTel (original P2/P3)

- [ ] Native transaction/branch/dialog/trace association, versioned events and observation IDs.
- [ ] OTel export queue, collector, trace linkage for branch and deferred flows.
- [ ] Secure HEP TLS and negative trust tests; verified collector auth if supported.
- [ ] Reload policy and destination epoch semantics; old routing generation correlation without stale privacy permissions.
- [ ] TSILO scenarios (registered, deferred, push, REGISTER, resume, timeout/CANCEL, guest trap, fallback and duplicate events).
- [ ] Verify capture when guest crashes, internal planned vs committed vs sent; separate CDR.
- [ ] Production redaction and tenant negative tests, observability outage and memory profiling.

**Gate:** Deferred call A can be followed through v1->v2 hot reload with actual SIP captures and linked native trace events (different REGISTER Call-ID), no duplicate send/effect, collector and OTel outages isolated. Secrets absent in output stores.

## H3 — Scaling and optional features (original P4)

- [ ] Multi-node capture IDs and owner/flow correlation, clock sync.
- [ ] Benchmark sustained load, storage footprint, retention and pressure recovery; alerts/runbooks.
- [ ] Optional RTCP from qualified source; skip with explicit reason if unsupported.
- [ ] Authorized deep links in existing admin UI/CLI, trace link; no HOMER fork.
- [ ] Evaluate optional direct HOMER OTLP mappings after baseline; only add with verification.
- [ ] Production rollout canary, upgrade compatibility, rollback and graceful drain.

**Gate:** documented supported features and known gaps, reproducible load benchmark, verified retention and isolation, no misleading live transaction failover claim.

## Detailed test matrix

Each mandatory test at its milestone must run in CI or documented qualified lab; record setup, version/digest, assertion results, logs/traces and timing. Optional features are not claimed supported if skipped. Use deterministic synthetic IDs and fixtures, simulated clock/barriers for races, bounded real-time wait for HOMER index.

### Encoder, transport and queue

| ID | Case | Assertions |
|---|---|---|
| HEP-01 | IPv4 HEP3 SIP | Header magic, total length, chunk endian/length/address/ports/type/id/time, exact payload match independent decode. |
| HEP-02 | IPv6 and IPv4 mapped address | Correct family and chunks, no silent invalid mixed family. |
| HEP-03 | Timestamp min/max and invalid | Correct fractional usec, deterministic reject overflow/invalid. |
| HEP-04 | Frame/chunk length boundary | Checked u16 total including metadata; no overflow or silent truncated SIP, oversized capture dropped only. |
| HEP-05 | Payload with CRLF, binary bytes, optional auth/correlation | Accurate byte field, no NUL/string assumption; only enabled supported extensions. |
| HEP-06 | TCP partial/coalesced frame reads | Independent stream decoder parses all complete frames. |
| HEP-07 | TCP write timeout/partial/disconnect | Close/reset old stream, no dangling tail on new stream; uncertain counter, no blind duplicate send. |
| HEP-08 | UDP one frame per datagram and max datagram cap | Correct boundary and drop for oversized. |
| HEP-09 | TLS valid certificate and wrong name/CA | Successful encrypted session only when trusted; no plaintext fallback. |
| HEP-10 | Disabled exporter | No connection attempts, copy/allocation overhead bounded. |
| HEP-11 | Count and byte quotas under concurrent load | All retained resources bounded including batches, exact drop/release accounting. |
| HEP-12 | Slow sink and backoff | Producer returns without waiting, bounded task count, retry jitter and max age. |
| HEP-13 | Shutdown or disabling with pending queue | Deadline respected, release all permits/pins, discard accounted. |
| HEP-14 | Malformed metadata/redaction failure | Safe drop, no native panic or leaked raw data. |
| HEP-15 | Fuzz model and independent receiver | No overflow/panic and validation rejects invalid cases; retain minimal reproducer. |

### Capture and interoperability

| ID | Scenario | Assertions |
|---|---|---|
| SIP-OBS-01 | SIPp -> KSIP -> Asterisk INVITE/ACK/BYE | Native receive/send observations per actual traffic, correct call ID/header/body after privacy processing; SIP call succeeds. |
| SIP-OBS-02 | Asterisk native exporter only | HOMER ingests and searches expected synthetic SIP records and capture ID. |
| SIP-OBS-03 | Both exporters | Distinct agent IDs and actual endpoint directions; call flow usable, duplicate observer records not treated as different calls; B2BUA leg IDs not assumed equal. |
| SIP-OBS-04 | REGISTER and auth challenge | Capture correct call IDs and statuses, secrets absent, auth still works. |
| SIP-OBS-05 | UDP retransmission / native OPTIONS / stateless response | Capture every configured real send/receive, no duplicate routing action from tracing. |
| SIP-OBS-06 | TCP fragmentation/coalescing | One observation per parsed SIP message, correct endpoints. |
| SIP-OBS-07 | TLS and WS/WSS when implemented | Native post-decryption/message framing, not ciphertext; transport facts accurate. |
| SIP-OBS-08 | Header/URI and SDP transformation | RX/TX show actual pre/post sanitized message, transmitted bytes unchanged by redaction. |
| SIP-OBS-09 | CANCEL and branch-failure/failover | Correct order/source, multiple branches, no duplicate original call, failed send not fake successful capture. |
| SIP-OBS-10 | HOMER API/UI search | Authorized search for Call-ID in bounded time returns expected actual records; manual ladder smoke check; auth denied test. |
| SIP-OBS-11 | Optional RTCP / QoS | Tested supported HEP report representation and association; known report values visible; no raw RTP capture. |

### Deferred, hot-swap and causality

| ID | Scenario | Assertions |
|---|---|---|
| COR-01 | Offline recipient -> push -> REGISTER -> resume | Native wait ID, explicit relation between distinct call/registration IDs, HEP shows real SIP only. |
| COR-02 | Already registered recipient | Immediate forward; no fabricated wait/push. |
| COR-03 | Caller CANCEL before registration | Native cancellation and trace linked; no later branch or successful egress record for unsent branch. |
| COR-04 | Duplicate REGISTER and INVITE retransmission | Real retransmits captured per policy, branch/push deduped by engine; trace marks outcomes. |
| COR-05 | Another branch answers while waiting | No prohibited new branch, late valid 2xx native semantics unchanged. |
| COR-06 | Reload from routing generation 42 to 43 during wait | New requests gen43, resume gen42/config; observation metadata attributed correctly. |
| COR-07 | Guest trap before commit | Capture ingress, trap and safe fallback; no fake egress or double send. |
| COR-08 | Post-commit effect uncertainty or fallback | Correlation records known/unknown states; no HEP-driven replay; accounting unaffected. |
| COR-09 | Collector/OTel both fail during wait | Wait expires/resumes correctly, telemetry independently drops, no blocking. |
| COR-10 | Cross-node registration and transaction owner | Node/capture IDs distinct, causal link, old epoch rejected, no assumption shared socket migration. |
| COR-11 | Same Call-ID across tenants or fork tags | Authorization boundary and distinct native resources, no erroneous cross-tenant search association. |

### Security, performance, operations

| ID | Scenario | Assertions |
|---|---|---|
| SEC-01 | Sentinel auth/password, custom header, URI token | No sensitive value in exported captures, logs, traces, HOMER API/PCAP; actual SIP behavior maintained. |
| SEC-02 | SDP crypto/ICE, MESSAGE body, multipart, compact/repeated headers | Body/field allowlist, valid sanitized Content-Length, malformed safely omitted. |
| SEC-03 | Cross-tenant access attempt | Server-side deny or separate storage/deployment; UI hide alone not accepted. |
| SEC-04 | Untrusted exporter/endpoint and TLS invalid | Ingress/egress restricted, unauthorized endpoint rejected, key not logged. |
| SEC-05 | Tighten privacy / change endpoint during hot reload | New policy applied immediately, incompatible queued payload discarded, no cross-trust redirect. |
| SEC-06 | Unauthorized management change / trace link | Denied and audit metadata; no credential query string, correct URL encoding. |
| SEC-07 | Retention / backups / disk pressure | Synthetic aged capture removed according to actual storage policy, backups bounded, separate SIP readiness. |
| OBS-01 | Collector down during nominal traffic | Same call correctness, independent exporter error/drop gauges and recovery, memory bounded. |
| OBS-02 | OTel backend/collector unavailable | No blocking calls, bounded trace loss, HEP unaffected. |
| OBS-03 | Long soak and repeated restart/reload | No leaked tasks, queue permits, native transaction/generation pins. |
| OBS-04 | Capture disabled vs nominal enabled vs overload | Report p95/p99/CPS/CPU/RSS and gates from config/performance doc; drops explicit. |
| OBS-05 | Sampling policy | Deterministic same-call coherence, expected ratio across synthetic diverse IDs, filters documented. |
| OBS-06 | Metric conservation/alerts | Counters reconcile admitted/queued/sent/dropped/uncertain at settled state; no huge label cardinality. |
| OBS-07 | Shutdown while collector unavailable | Deadline met, native shutdown unaffected, pending captures accounted. |
| OBS-08 | Upgrade HOMER image or config | Requalify ingestion/search/auth/retention, preserve intended persistent data, rollback rehearsed. |

## Delivery and verification checklist

- [ ] Source files and tests checked in to existing Rust repository.
- [ ] Config schema and fixture tested (not just Markdown).
- [ ] Docker Compose resolves with pinned actual release images and starts, readiness verified.
- [ ] Unit/property/fuzz/interop/failure tests executed and logs stored (sanitized).
- [ ] Call-flow screenshots or API records for synthetic call, separate capture IDs and native correlation trace.
- [ ] Baseline and load benchmark report with known performance gaps.
- [ ] Operator docs: enable/disable, secrets, retention, storage, outage, drop meaning, TLS, upgrade and rollback.
- [ ] No language-specific SDKs, no extra routing language, no UI fork.
- [ ] Explicit list of test failures, skips and unsupported features, not hidden behind successful ZIP packaging.
