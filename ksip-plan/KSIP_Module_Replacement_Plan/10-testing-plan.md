# 10 — Testing strategy and Docker Compose integration lab

This is a build-and-test specification for Codex. The lab is not included as an executable Compose configuration because KSIP's actual image/entrypoint, WIT artifact and config schema do not yet exist as verified implementations. Implement the lab in the actual repository, pin compatible versions, then run and record results rather than claiming this plan has been executed.

## 1. Layered testing

| Layer | Tests |
|---|---|
| Pure unit | URI/header/SDP parsing, serializers, routes, prefix data, quota, state transitions, retry classification. |
| Property/fuzz | Malformed/multipart inputs, message framing, CSeq and header combinations, bounded expansion, state event permutations. |
| Rust subsystem | Simulated clock, scripted network, transactional owners, registrar versions, timer cancellation, KV/TTL/CAS, pool probes, media cleanup. |
| ABI conformance | Minimal test-only WASM components, success/failure, invalid types/outcomes, resource handle scope, denied capabilities, trap, timeout, memory and host call limits, version compatibility. |
| Integration | SIPp UAC/UAS and Asterisk, RTPEngine, PostgreSQL/Redis, push/HTTP mock, broker when in scope. |
| Interoperability | Compare documented supported behavior with reference Kamailio and independent SIP implementations, not byte-for-byte header order. |
| Fault injection | Service failure/hang, duplicate results, partitions, process kill, runtime trap, reload, cancellation races. |
| Performance | Requests/s, calls/s, active transactions, memory, queue depth, latency percentiles and overhead across network and guest execution. |

Use deterministic clocks and barriers in unit/concurrency tests; avoid relying on sleeps for race correctness. Run real-time scenarios in integration lab. Retain SIP traces and correlation IDs as sanitized artifacts. Do not use real customer data or credentials.

## 2. Docker Compose lab

```mermaid
flowchart LR
    U[SIPp UAC / mobile UAC fixture] --> K[KSIP under test]
    U -. reference profile .-> REF[Kamailio reference]
    K --> A1[Asterisk 01]
    K --> A2[Asterisk 02]
    REF --> A1
    REF --> A2
    K --> M[RTPEngine]
    K --> R[Redis]
    K --> PG[PostgreSQL]
    K --> P[Push/HTTP mock]
    K -. cluster profile .-> K2[KSIP node 02]
    K2 --> R
    K2 --> B[NATS or chosen bus]
    K --> B
    T[Test runner] --> U
    T --> K
    T --> P
```

### Services and profiles

| Compose service | Role | Required configuration/readiness |
|---|---|---|
| ksip | Candidate server | Build actual Rust repo Dockerfile; mount validated config/routing artifacts read-only; expose UDP/TCP and TLS/WS as tested; admin readiness and metrics. |
| asterisk-01 | First PBX | PJSIP endpoint/trunk, deterministic dialplan for answer, reject, busy, early media, hold and timeout; synthetic auth; CLI/health probe. |
| asterisk-02 | Independent second PBX | Same features, distinct response marker/backend identity for dispatcher/failover. |
| sipp | Traffic generator | Scenario runner in lab network, XML scenarios/checkable assertions, PCAP/media fixtures where needed. |
| rtpengine | External media relay | Use compatible pinned build, control endpoint and RTP port range, userspace mode if supported; explicitly document any privileges. |
| redis | Contact/KV data | Authenticated synthetic test instance, health check, clear state per isolated test. |
| postgres | Accounts/CDR fixtures | SQL migrations and synthetic users, readiness query. |
| push-mock | Fake push/HTTP | Record requests by idempotency key, configurable delay/reject/duplicate/failure, optionally notify mobile fixture to REGISTER. |
| kamailio-reference | Optional reference profile | Pinned Kamailio image, synthetic equivalent cfg with tm/registrar/tsilo/dispatcher where comparisons needed. |
| ksip-02, broker | Cluster profile | Distinct owner/epoch, shared store, cluster bus and flow routing. |
| test-runner | Orchestration | Start profiles, wait readiness, run scenarios, assert metrics/events/packet traces, collect logs, clean isolated project. |

Use isolated internal network(s) and host ports only when explicitly needed; no public production socket exposure. Pin image tags/digests tested by CI; do not use latest for reproducibility. Healthcheck checks actual availability of the relevant protocol or control channel. Never assume Compose dependency startup means ready. Provide profiles: basic, media, deferred, cluster, reference. Configure media IP/range so SIPp and Asterisk can send real RTP in the lab; test userspace relay before privileged/kernel acceleration.

Implement actual checked-in files in the target repo:
```text
deploy/lab/
  compose.yaml
  config/ksip.toml
  asterisk/{pjsip.conf,extensions.conf,rtp.conf}
  reference/kamailio.cfg
  fixtures/{db-seed.sql,guest-artifacts,...}
  mock/{push,http,...}
  run-tests.sh
tests/sipp/
  basic/
  registration/
  dispatcher/
  media/
  deferred/
  fault/
  cluster/
```

Do not add guest language SDK projects to fixtures. Use minimal validated contract-compatible WASM fixture(s). Build/configure test images during CI. Use Asterisk CLI/health and SIPp exit statuses plus host metrics and trace assertions; exit status alone cannot prove effects/cleanup.

### Runner contract (commands to implement)

```text
docker compose -f deploy/lab/compose.yaml --profile basic up -d --build
# wait for real readiness; test runner handles failure diagnostics
docker compose -f deploy/lab/compose.yaml run --rm test-runner --suite basic
# profiles/suites media, deferred, cluster, reference and fault as implemented
docker compose -f deploy/lab/compose.yaml down -v
```

These are proposed commands, not commands verified to exist. The runner should select a unique project/service namespace, enforce suite deadlines, capture logs before cleanup, return nonzero on failed/skipped mandatory scenarios, and clean only its own disposable test resources.

## 3. SIP protocol and routing scenarios

| ID | Scenario | Assertions |
|---|---|---|
| SIP-01 | INVITE through KSIP to Asterisk | Correct 100/180/200 as configured, ACK and BYE; Call-ID/CSeq/tags, route/Via behavior, transaction cleanup. |
| SIP-02 | OPTIONS/local stateless response | Valid status and headers, no unexpected transaction leak. |
| SIP-03 | INVITE retransmission | Matched transaction, no independent second INVITE or duplicate business effect; expected retransmissions allowed. |
| SIP-04 | CANCEL before answer | Correct matched CANCEL and INVITE response handling, downstream cancellation; no orphan branch. |
| SIP-05 | Non-2xx and ACK | Correct hop-by-hop handling, final response/retransmission state. |
| SIP-06 | Fork 2xx and late 2xx | Preserve SIP proxy obligations for multiple successful branches, cancel remaining eligible branches; correct tags and branch mapping. |
| SIP-07 | Timer timeout | Correct configured native timeout, resource reclamation. |
| SIP-08 | Malformed/oversize frames, Max-Forwards exhausted | Safe reject/drop per policy, no panic/unbounded allocations, proper hop handling. |
| SIP-09 | Reliable transport fragmentation/coalescing | Correct message framing, Content-Length, no request mixing. |
| SIP-10 | TLS/mTLS failure and acceptable peer | Correct certificate policy and no credentials leaked. |
| DSP-01 | Two healthy backends | Policy picks expected backend; account for selected algorithm. |
| DSP-02 | Backend down / recovered / drain | Probe state and thresholds; new traffic excludes unavailable/drained destination; live calls not blindly terminated. |
| DSP-03 | Allowed failure failover | New distinct branch, no repeated first target unless configured; limits and final response correct. |
| DSP-04 | Concurrent least-load selection | Reservation counters consistent after successes, failures and timeouts. |
| TOP-01 | Hidden topology in request/response and in-dialog | Internal state restored, token tampering refused, route loop prevented. |
| AUTH-01 | Digest challenge valid/invalid/expired/replay cases | Authorization correct; private values not leaked. |
| SEC-01 | Untrusted relay/tenant/key, flood limits | Denied early; guest resource budget protected. |

## 4. Registrar and NAT tests

| ID | Scenario | Assertions |
|---|---|---|
| REG-01 | Register and lookup | Host persists correct authorized binding and route; commit event emitted once logically. |
| REG-02 | Refresh and expiry | Update revision, preserve relevant identity, remove expired binding; no stale route. |
| REG-03 | Deregister specific and wildcard | SIP-valid removal semantics; correct resulting contact set. |
| REG-04 | Distinct devices, q & method support | Eligible contacts selected with correct tenant/method and policy. |
| REG-05 | AoR same user different domain/tenant | No cross-tenant binding or deferred wake. |
| REG-06 | Path, received, rport and NAT | Correct routing back through stored path/flow, no blind Contact rewrite. |
| REG-07 | WS/TCP/TLS flow closes | Flow invalidation/registration policy handled; no reuse stale socket. |
| REG-08 | Out-of-order / failed auth REGISTER | Reject invalid update, don't emit committed event. |

## 5. Deferred INVITE / TSILO acceptance matrix

| ID | Scenario | Assertions |
|---|---|---|
| DEF-01 | Contact already reachable | Forward immediately, no defer or push. |
| DEF-02 | Offline then push then REGISTER | Wait committed before push; transaction remains live; registration adds eligible INVITE branch; successful call. |
| DEF-03 | No registration | Expire within configured and native SIP bounds, legal final response if still possible, no index leak. |
| DEF-04 | CANCEL before push dispatch / while waiting | Suppress pending effects when possible, no future branch, native cancellation behavior. |
| DEF-05 | CANCEL races resume commit | Serialize owner decision; either branch created then correctly cancelled, or no branch; no append after terminal. |
| DEF-06 | Registration races lookup/watch | Force registration before, inside and after watcher setup; no missed eligible contact. |
| DEF-07 | Duplicate refresh/event/out-of-order | One branch per permitted binding attempt, reject stale data, no duplicate push on retransmit. |
| DEF-08 | Multiple devices register | Respect policy and limits; each eligible distinct binding attempted at most once per policy revision. |
| DEF-09 | Existing fork answers while late branch pending | Stop prohibited new branches, handle already-created successful responses correctly. |
| DEF-10 | Binding expires or disconnects before append | Skip stale invalid target; continue waiting or fail per policy. |
| DEF-11 | Duplicate INVITE while deferred | Same native transaction; push effect not re-emitted as new intent. |
| DEF-12 | WASM reload during deferred call | New requests v2, old resume v1/config snapshot; v1 unloaded only after last reference. |
| DEF-13 | Trap before commit during resume | No partial edits/branch effects, compatible fallback or native safe failure. |
| DEF-14 | Trap after branch send / push uncertain | Committed IDs and state preserved; no blind repeat; unknown outcome handled. |
| DEF-15 | Cross-node registration | Event owner routing, duplicate/stale epoch rejection, correct flow delivery. |
| DEF-16 | Per-AoR/tenant/node limit exhaustion | New waits rejected predictably; existing work unaffected, memory bounded. |
| DEF-17 | Concurrent unrelated calls | Pending wait does not hold worker or block unrelated calls. |
| DEF-18 | HTTP/DB response delayed past CANCEL | Ignore late decision; cleanup/reconcile side effect, no transaction revival. |
| DEF-19 | Reload/cancel/timeouts repeated in stress | No retained waits, timers, owner refs, component pins, media resource leaks after settling. |
| DEF-20 | Push failure and duplicate callback | Bounded retry/failure policy, explicit effect ID, no inconsistent wait. |

## 6. Media tests

| ID | Scenario | Assertions |
|---|---|---|
| MED-01 | Offer/answer basic relay | Correct SDP addresses/ports/codecs and actual bidirectional RTP. |
| MED-02 | Early media from 18x | Relay association per branch, correct answer state. |
| MED-03 | Late offer in 2xx + ACK answer | Correct offer/answer phase and dialog. |
| MED-04 | Forked media + sibling fails/CANCEL | Only affected branch cleanup, winning media works. |
| MED-05 | re-INVITE/UPDATE failure | Established session preserved when required. |
| MED-06 | BYE/dialog expiry | Release session, no orphan relay state. |
| MED-07 | Relay unavailable, timeout, unknown result | Valid failure/reconciliation policy, no blind duplicate allocations. |

## 7. Reload/ABI, state, resilience

| ID | Scenario | Assertions |
|---|---|---|
| ABI-01 | Compatible component and invalid import/version | Accept supported, reject incompatible before publish. |
| ABI-02 | Denied capability, stale/foreign handle, oversized state | Reject, no tenant leak or host panic. |
| ABI-03 | Infinite loop, memory growth, large host responses | Interrupt/quota; host still serves traffic. |
| ABI-04 | Guest mutable globals reused | Reset/isolate; no cross-tenant leak. |
| REL-01 | Candidate bad config/validation failure | Old generation remains active. |
| REL-02 | New artifact while active call exists | Existing pinned callbacks use original config/version, new calls use latest. |
| REL-03 | Repeated reloads/drain/rollback | Bounded retained generations, correct pins, no premature unloading. |
| REL-04 | Compatible fallback before and after effects | Effect journal obeyed, no repeated INVITE/CDR/push/media. |
| DB-01 | Local KV TTL/CAS and quotas under load | Atomic behavior and bounded memory. |
| DB-02 | DB unavailable/pool exhaustion | Bounded timeout, proper fail policy. |
| EVT-01 | Broker duplicate/reorder/disconnect | Dedupe/reconciliation, bounded queue and event revisions. |
| HA-01 | Node restart, socket loss, stale owner epoch | Documented partial survivability; no false seamless failover claims. |
| OPS-01 | Authenticated admin, denied user, redaction | No sensitive data or unauthorized configuration access. |

## 8. Benchmarks and acceptance reporting

Workloads: stateless OPTIONS, stateful call setup/teardown, retransmissions, forked calls, registration churn, pending push waits, external I/O delay, repeated reload. Measure throughput, latency p50/p95/p99, CPU/memory, queue/instance/pin counts, transaction/contact/dialog sizes, relay cleanup, event lag and error rates. Separate guest execution duration from I/O and core parsing; compare native fixed-route baseline, guest policy baseline and reference Kamailio when configured equivalently.

Record hardware, OS, build profile, image versions/digests, config, guest artifact digest, workload, repetitions and confidence/variance. Do not invent throughput targets from example TOML capacities. Establish realistic gates from initial benchmark and product requirement, then track regressions. Publish pass/fail/skipped reasons, logs/traces, and explicit compatibility gaps.
