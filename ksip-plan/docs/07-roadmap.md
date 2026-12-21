# 07 — Implementation roadmap and acceptance gates

This is a multi-stage engineering program, not an estimate of elapsed time. Every stage must produce working code and evidence before the next expands scope. A reference proxy with a narrow SIP subset is much easier than production ASBC parity; do not skip protocol state machines to focus on exciting WASM features. Track each task with owner/status/tests in repository STATUS.md. Dependencies and tools must be pinned after compatibility spike.

## Phase 0 — Foundations and risk spikes

- Initialize Rust workspace, lock toolchain/dependencies, formatting/lint, CI Linux and test artifacts. ADRs for licensing, parser choice, host ABI and component toolchains.
- Compare SIP parser candidates on header fidelity, invalid data, URI grammar, framing, license, fuzzing and allocations; choose reuse or independent implementation. Build corpus with sanitized SIP messages, no live credentials.
- Compile Wasmtime host with WIT world; validate WIT and actual Rust and TinyGo components. Check imports, memory, initialization, resource semantics, guest errors and trap. Verify no unsupported WASI capabilities are automatically granted. Test local SDK mock and real guest.
- Define fake clock, fake transport, operation journal and deterministic test harness interfaces early.

**Gate:** clean build from fresh checkout, pinned version matrix, two actual guest components invoke same test, ABI checks and trap handling; parser selection documented. No further phase until feasibility proved. If Go cannot compile selected WIT, revise contract or toolchain, not fake success.

## Phase 1 — SIP types, parser and UDP transport

- SIP methods (including extension), status, URI, addresses, headers as ordered repeated fields, byte body, parse diagnostics, serializer. Bounded grammar and length checks, compact header names, preserve original semantics. Parse/serialize corpus tests and fuzz harness.
- UDP listener, receive/send abstraction, local OPTIONS health, Max-Forwards handling and safe invalid-message policy. Basic stateless forwarding only as explicit test feature; no open relay.
- Add metrics and structured logs; benchmark parser and basic receive path. Test malformed packets, missing lengths, injection and IPv4/IPv6 as supported.

**Gate:** SIPp OPTIONS, parser round trips, fuzz smoke, malformed inputs don't panic or exhaust memory. No claim of stateful SIP yet.

## Phase 2 — WASM routing vertical slice

- Native host service linker, scoped resource table, event dispatcher, typed WIT decisions, snapshot init, overlay and validation. Rust and Go SDK generated bindings and idiomatic wrappers. Tiny example routes OPTIONS and rejects unknown methods; no fluent AST.
- Guest compile/preinstantiate/warm, limited pool, interruption and timeout, clean disposal of traps and stale handles. Deny unsupported imports. Integrate TOML server/app sections and JSON schema validation.
- Unit and conformance suite for resource lifetime, errors, data copies, invalid reply, capability denial, guest trap/infinite loop, config mismatch.

**Gate:** real SIPp message reaches each guest, valid guest-generated reply, invalid action rejected, infinite loop bounded, listeners remain responsive. No network side effects before commit.

## Phase 3 — Stateful transactions and proxy routing

- Implement UAS/UAC INVITE and non-INVITE state machines (RFC 3261 + 6026), timers and retransmission matching, branch IDs, provisional/final responses, response aggregation, ACK distinction, CANCEL, transport failure, loop handling.
- Serial and parallel branch scheduling with safe response selection and branch cancellation; use fake clock and deterministic network tests first. Guest chooses next hop, host owns Via/Max-Forwards and sends. Native emergency response path.
- SIPp and Asterisk lab: successful INVITE/ACK/BYE, non-2xx ACK, retransmission and cancellation before/after provisional response, upstream timeout, forked 2xx handling. Add call trace assertions rather than only success code.

**Gate:** stateful SIPp-to-Asterisk call; no duplicate logical branch on retransmits; deterministic timer and cancellation tests pass; no error reply to ACK. Clearly list unsupported extensions.

## Phase 4 — Registration, dialog routing, auth and transport expansion

- Registrar repository and contact expiry/CSeq/wildcard removal, local lookup; digest challenge/verification and trusted ingress policies; host gate prevents unauthorized relay. Atomic registration updates with response commit. In-dialog route set, tags, Record-Route and target refresh.
- TCP framing/pool/connection ownership, TLS/Rustls, DNS (RFC 3263) and transport selection. Add WebSocket/WSS and outbound/Path support in separate reviewable tasks if ready; don't claim support until tested.
- Config strict validation and service descriptors; state scopes with TTL, revision, CAS; lifecycle events.

**Gate:** authenticated REGISTER, lookup, successful and rejected calls, registration expiry and unregister, TLS/TCP framing, BYE through route set, unauthorized relay denied even on guest error. UDP remains stable.

## Phase 5 — Hot swap, rollback, fallback and state compatibility

- Immutable generation manager, signed artifact verification, trusted compile cache, manifest grants, candidate init/validation, active CAS pointer, pinned transactions and dialogs, reference tracking/drain. Config reload and last-known-good persistence. Native emergency policy.
- Action ledger, precommit fallback checks, one fallback attempt, postcommit recovery. Circuit breaker and stable canary assignment. State compatibility checks and revocation.
- Integration tests: swap during call and pending transaction, fallback precommit trap, invalid deployment, rollback, trap after send, incompatible state, draining and capacity, candidate failure.

**Gate:** active call survives routing-only swap; new calls identify new generation; packet capture confirms no unintended extra INVITE; deliberate denial cannot bypass auth; old generation drains without leaks. Document security policy for fallback.

## Phase 6 — External services and continuations

- Async broker for named HTTP, SQL, Redis, DNS and protected crypto; quotas, typed errors, parameters, idempotency and deadlines. Explicit continuation with stable operation ID and pinned generation, bounded payload, pending record, timeout/cancel/completion CAS.
- Mock auth service delay/failure, database tests, JWT introspection and digest cache with safe expiry; guest code uses actual language libraries or named host crypto.
- Fault injection before/after effect, cancellation while waiting, duplicate/delayed completion, external timeout and ambiguous delivery. Use outbox if durability needed, document semantics.

**Gate:** slow dependency does not starve transport, CANCEL prevents late relay, completion resumes correct generation, external effect is never blindly replayed. Service access isolation verified.

## Phase 7 — Dispatcher and advanced signaling

- Native health probes/counters, guest selection algorithms, failure events, native branch semantics, two Asterisk targets. Distinguish SIP status policy from router execution fallback. Consistent hashing/round robin/weights as ordinary guest code.
- NAT/contact rewriting policy, connection affinity, TLS/WSS, dialog events, topology and presence/feature subscriptions. Add each with RFC/interop tests. RTPengine control client and offer/answer/delete lifecycle, not media in WASM.

**Gate:** both targets selected by configured policy; failed target handled without duplicate unsafe calls; correct branch aggregation; media integration and NAT interop only claimed when verified.

## Phase 8 — Production ASBC migration features

- Upstream REGISTER confirmation and rollback, JWT and SQL cache behavior, mobile push registration/parking/resumption and sibling cancellation, feature-event/presence, transfer affinity, topology hiding, accounting/tracing, distributed state with fencing/ownership. See migration chapter for acceptance matrix.
- Dual-run sanitized differential fixtures against existing Kamailio; document intentional behavior differences. Failure-mode review per feature. Cluster, HA and rolling upgrades separate design.

**Gate:** all required migration scenarios pass on both reference and new system or have approved explicit differences; no credentials embedded; performance and security assessment before shadow/canary production. Do not replace production until operational approval.

## Phase 9 — SDK expansion and hardening

- C/C++, C#, JS/TS and Python only after each real conformance build. Package CLI, versioned SDK releases, docs, SBOM and signed artifacts. Cross-platform Linux x86-64/ARM64 CI. Native and guest fuzzing, long soak, load tests, failure drills, CVE handling and rollback drills.
- Evaluate newer component async model and alternative ABI only if portability and performance improve. Keep v1 contract stable and version changes explicitly.

**Gate:** reproducible releases, support matrix, security review, measured performance reports, documented known gaps and upgrade path.

## Delivery checklist per milestone

| Evidence | Required |
|---|---|
| Source | small reviewed change, no fake implementation |
| Tests | commands, results, deterministic and network coverage |
| Protocol | relevant RFC sections and state invariants |
| Security | permission, invalid-input, timeout, fail-closed tests |
| Operations | config examples, health/log/metrics and cleanup |
| Documentation | updated ADR/STATUS and known limitations |

## Scope management

Initial release is a narrow stateful proxy with registrar, Go/Rust WASM and tested swaps. B2BUA, transcoding, media mixing, general-purpose WASM hosting, arbitrary guest network, every Kamailio module, cross-node live TCP migration, distributed exactly-once and universal language support are non-goals. Build independent services only as requirements demand. Avoid premature microservices and architecture sprawl; crates may be merged initially, maintaining conceptual boundaries.
