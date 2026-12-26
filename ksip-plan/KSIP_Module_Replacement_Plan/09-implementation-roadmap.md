# 09 — Implementation roadmap

## Delivery strategy

Treat the module catalog as a backlog by behavior and priority, not one Rust crate per Kamailio module. Each phase has a dependency gate, must include tests/docs and leave existing supported functionality usable. Adjust the sequence to the actual repository; if an equivalent feature exists, verify it and close the corresponding task instead of reimplementing it.

No language-specific SDK implementation or new language routing project is in scope. Use native Rust host tests, ABI component fixtures and end-to-end SIP traffic.

## P0 — SIP proxy foundation and WASM host

**Prerequisites:** inventory repository; decide core SIP model, protocol standards, runtime version and artifact format. Record design decisions.

- [ ] Bounded SIP parser/serializer with typed headers/URI/method and unknown extension preservation.
- [ ] UDP/TCP/TLS transport; framing, DNS resolution baseline and safe connection lifecycle.
- [ ] Native transaction FSMs, branch IDs, timers, retransmissions, CANCEL/ACK and reply aggregation.
- [ ] Record-Route and Route processing, Max-Forwards and validation, stateless reply.
- [ ] Baseline ingress ACL, flood/size/rate limits, observability.
- [ ] Minimal WIT contract, host resource handles, typed route outcomes, validation, capability enforcement.
- [ ] Wasmtime invocation limits, trap recovery, staging/commit model, immutable generation + config snapshots and active/fallback mechanism.
- [ ] Unit/property/fuzz tests, SIPp basic proxy with Asterisk; ABI harness, invalid return/trap tests.
- [ ] CI build and test commands recorded; synthetic configuration fixture.

**Gate:** basic INVITE (100/180/200/ACK/BYE), OPTIONS, cancellation, retransmissions and timeout behave correctly; no malformed-message crash; duplicate receives do not forward duplicate independent transactions; trap before commit safely falls back; invalid deployment leaves active generation intact. Initial coverage: tm/sl/rr/maxfwd/sanity, basic pv/textops, security limits.

## P1 — Practical access SBC + backend dispatch + media

- [ ] Destination registry, probe scheduler, health thresholds, drain, load reservations and snapshots.
- [ ] Forking and retry policy with native constraints; route policy and number transformations via generic guest.
- [ ] Dialog tracking, lifecycle hooks, topology hiding/stripping, hosted authentication/ACL baselines.
- [ ] Native RTPEngine control integration, SDP offer/answer and cleanup across early/late offer and fork.
- [ ] CDR events, native trace/HEP-ready integration, metrics and admin endpoints.
- [ ] Test two Asterisk backends, real media, failover, load policies, topology, full call teardown.

**Gate:** healthy backends selected; down backend avoided; in-flight calls survive route reload where feasible; no duplicate billing/send; relay resources cleaned, actual media validated. Coverage: dispatcher, keepalive, dialog, sdpops, rtpengine, acc, permissions, topology, route utility families.

## P2 — Registrar, NAT, auth, state

- [ ] Native registrar/repository and contact resolution, expiry, multiple contacts, q and method filtering.
- [ ] Digest auth, trusted peer/tenant authorization, credential provider and secret refs.
- [ ] Shared KV with TTL/CAS/atomic counters; Redis/Postgres adapters where needed.
- [ ] SIP Path, NAT/received-flow and Outbound registration handling; WS/WSS if target deployment needs it.
- [ ] Registration event publication after commit, revision/flow validation and tests.
- [ ] Unit/integration scenarios for auth, refresh/removal/expiry, multi-device, tenant isolation, TCP/TLS/WS disconnect.

**Gate:** valid contacts route to correct reachable destinations, expired or unauthorized contacts do not; scope/limits tested; new capability has typed contract and no guest secrets.

## P3 — Deferred transactions (TSILO) and async I/O

- [ ] Single transaction owner/event ordering, defer model, trigger index, timer/revision/cleanup and quotas.
- [ ] Atomic lookup/watch/recheck; committed registration events; late branch append and dedupe.
- [ ] Define serialized continuation metadata, typed resume event, pending operation/effect journal.
- [ ] Push mock integration; host async HTTP/SQL operations, timeouts and late result handling.
- [ ] Pin routing/config generation across waits; compatible fallback; multiple reload tests.
- [ ] Full cancellation/timeout/registration race, already-forked branch tests, duplicate pushes and quota tests.

**Gate:** full TSILO scenarios in test plan pass; old generation resumes correctly; zero leaked waits/branch references/pins after cleanup; host can service other calls while guest transaction waits.

## P4 — Distributed services and operations

- [ ] Explicit node/epoch IDs and transaction ownership, shared registrar, inter-node flow delivery policy.
- [ ] Cluster events, dedupe, recovery/reconciliation, stale-event rejection, storage failure policy.
- [ ] Durable CDR/outbox, event broker adapter, administrative commands and audit.
- [ ] Config/ABI rolling upgrade strategy, readiness/liveness/drain, resource/retention budget.
- [ ] Two KSIP instances in lab; cross-node deferred registration, node failure and restore, unavailable DB/event bus.
- [ ] Performance baselines and capacity plan; no unjustified live-failover claims.

**Gate:** cross-node binding and event route correctly; no claim of migrating live sockets or transactions after process death; known limitations documented; graceful drain/reload tested.

## P5 — Supplementary and specialist features

Implement only in response to actual deployments: presence packages, MWI/BLF, PUBLISH/SUBSCRIBE, offline MESSAGE mailbox, credit control, STIR/SHAKEN, alternate relay/DB connectors, IMS and carrier features. Prioritize according to customer need, scope role and protocol; each service requires separate feasibility and interoperability review.

## Cross-cutting backlog

| Domain | Artifact | Done criterion |
|---|---|---|
| Protocol | Core invariants docs and conformance matrix | Positive and negative traces with assertions |
| Host ABI | Versioned WIT, resource permissions, fixtures | Validated by parser and runtime, incompatible versions rejected |
| Config | Schema, data-only examples, migration policy | Candidate validation, rollback and old snapshot tests |
| Resource ownership | Generation/transaction/branch/dialog/wait lifecycles | Cancellation/failure/reload leak tests |
| Security | Threat model and privilege matrix | Ingress, sandbox, secret, admin and outbound limits tested |
| Performance | Benchmarks, realistic traffic profiles | Results reproducible; compare baseline and regression |
| Operations | Metrics, admin, health, trace, on-call runbook | Observable failure and rollback paths |
| Packaging | Reproducible builds and Docker images | Pinned versions, SBOM/license review, synthetic test fixtures |

## Definition of done per behavior

- Semantics documented and linked to catalog entries.
- Native code with bounded resources, explicit errors and permission checks.
- WIT API where required; no language-specific SDK work.
- Unit/property tests and integration scenarios exercised and reported; failure paths covered.
- Actual build/test commands and outcomes recorded; flaky tests investigated.
- Backward compatibility or migration notes for any public contract/config change.
- Observability and cleanup assertions.
- No claims of complete Kamailio parity unless individually verified.
