# 05 — Routing generations, deployment, hot swap and fallback

## 1. Immutable deployment unit

A routing generation consists of a unique monotonically allocated ID, immutable artifact digest and compiled component, validated application config snapshot/digest, capability grant, service graph leases, state schema compatibility, warmed bounded instance pool, and health metadata. Active reference points to one generation or a versioned canary assignment policy. Use an atomic Arc swap or equivalent. Config-only change creates new generation. Runtime counters/health are mutable metadata, never mutate the code/config/permission snapshot beneath in-flight events.

### Package format

`router.ksip` is a bounded archive containing `router.wasm` (component), `manifest.toml`, `config.schema.json`, checksums and detached signature/attestation. WIT version and exact supported world, toolchain metadata, state read/write versions, permissions and resource requirements in manifest. Optional SBOM and source provenance. Hash/sign canonical manifest and artifact/schema digests; reject duplicate names, symlinks, absolute paths, path traversal, oversized decompression, unknown required entries, signature failure and unsupported imports. Host does not trust package-supplied grants: operator policy intersects requested permissions. Never accept precompiled native cache from untrusted upload.

## 2. Control plane state machine

`Uploaded -> Verified -> Compiled -> Instantiated -> Initialized -> Validated -> Staged -> Active -> Draining -> Retired` with terminal `Rejected` and `Quarantined` as appropriate. A candidate is never assigned live events before Staged. All transitions audited. Upload and compilation bounded and off hot path. Candidate readiness checks validate real guest exports and synthetic events with mock or read-only services. Initialization may not send real SIP requests or mutate shared business state. Activation CAS checks expected previous generation, persists desired state, updates atomic pointer, records outcome; define recovery for process death during activation. Keep prior known-good artifact/config and enough warm capacity for fallback. Failed candidate never touches active config. Rollback is a new audited activation, not an unversioned file overwrite.

![Hot-swap and drain](../diagrams/09-hot-swap.svg)

## 3. Affinity and draining

- Initial transaction pins generation at match/create. All retransmissions, response/branch/failure callbacks, pending I/O, timers and cancellation notification reuse that reference. Native protocol operations may not require guest at all.
- Dialog pinning is separate: default pin to originating generation when guest state or policy requires it. ACK to 2xx and in-dialog BYE/re-INVITE route using native route sets; guest version selection consults dialog metadata. Early forked dialogs carry distinct tags. New dialogs use active generation, not random per-packet routing.
- Generation remains alive while references exist; instance leases and operation queues hold references. Track active transactions, dialogs, pending operations, instance count, drain age. Old dialog versions can live hours. Explicit compatible migration only after schema and policy checks; avoid forced unload that breaks callbacks. Set deployment retention budget; if exceeded, reject new upgrades or perform operator-approved drain/migration. Never discard live refs silently.
- Existing TCP/TLS connections do not restart just because the routing component changed. Connection authentication policy is separately defined; revocation can invalidate old permission snapshots.
- On rollback, new work uses approved old version; active v2 work drains under v2 if safe, or native recovery if quarantined. Do not blindly resume incompatible continuations under v1. Record exact pinned version in traces and per-event logs.

## 4. Fallback is not failover

Upstream SIP destination failover is a normal routing decision after branch failure (e.g. select another Asterisk based on code and policy). Router component fallback handles execution failure. Never trigger the latter just because guest chose 403, 404, 503, or a legitimate rejection. Business errors and dependency errors are delivered to policy, not interpreted as crashes. Security-sensitive events default fail-closed; fallback requires explicit equivalent authorization policy and compatible state/config. Security revocation applies across all generations.

### Algorithm

1. Capture immutable event input, transaction revision, generation, deadline and effect ledger. Execute primary with private overlay and no irreversible guest-visible writes.
2. Success: validate/commit once. On invalid action, trap, timeout, memory or instance failure: discard overlay, poison instance, classify failure. If deadline expired or state advanced/cancelled, no replay.
3. Check allowlisted failure class, remaining budget, phase, effect ledger, security compatibility, state schema and fallback readiness. If **no relevant effect committed or possible**, and approved fallback understands context, invoke fallback once on original snapshot. If it proposes a continuation or write, same validation applies. For pinned transaction, record explicit recovery generation only for events compatible with that decision; do not silently mix future callbacks.
4. If there are committed or ambiguous effects, do not replay original invocation. Native engine uses existing SIP transaction/branch state, schedules reconciliation or emits a recovery event with effect identities to a verified handler. Native retransmission is not a new logical request.
5. If fallback traps or is unavailable, use native protocol-safe emergency handling. New request may receive 500/503 with bounded Retry-After as policy permits; ACK receives no error response; matching CANCEL and required retransmissions handled natively. Never forward unauthorized messages or leak internal errors. Preserve existing state; do not generate BYE as a proxy merely because guest crashed.

![Fallback decision tree](../diagrams/07-fallback.svg)

| Failure | Expected action |
|---|---|
| Trap, fuel/epoch exhaustion before commit | Eligible for one approved fallback, otherwise native recovery |
| OOM, invalid resource, invalid action | Discard instance, classify and limit retries |
| Config/init/ABI failure | Reject candidate; previous active unaffected |
| Explicit application deny | Commit denial; no fallback |
| I/O timeout | Typed error/continuation; effect ambiguity considered |
| Crash after upstream send | Preserve branch, no new INVITE; reconcile |
| Cancellation races with guest | Revision check rejects stale commit; ignore late result |
| Incompatible state version | Block fallback/migration; operator remediation |
| Both routers fail | Native emergency handling, circuit breaker |

## 5. Health and canary

Observe trap/timeout/invalid decision rate, per-generation latency, pool starvation, upstream/HTTP errors and SIP response class distribution. Avoid automatic rollback on normal busy/auth failures. Minimum sample size, sliding windows, hysteresis, cooldown, operator-set thresholds and audit trail; isolate security-denying changes from statistical rollback. E.g. candidate starts at 1%, then 5%, 25%, 50%, 100% after explicit gates. Stable keyed hash over tenant and initial dialog/transaction identity assigns only new work; retain affinity. Candidate synthetic events should be side-effect-free; shadow traffic can compare pure decisions but must never send duplicate SIP requests or pushes. Admission budget includes both versions. Circuit breaker stops new candidate traffic; does not destroy its in-flight state. Emergency native handler must be tested independently.

## 6. Acceptance criteria

During a real SIPp/Asterisk call: activate v2, start new call (v2 marker), complete old call with original routing, rollback and start v1 call, capture dialogs and packets. Assert no socket reset, no duplicate initial INVITE except legal retransmission, no lost ACK/BYE/CANCEL due to swap. Candidate with bad ABI/init/config cannot activate. Trap before relay leads to one fallback relay; trap after committed send never generates second logical branch solely from fallback. Force old-version continuation after new activation; it uses original config and handler. Resource retention counts return to zero after drain. Test activation CAS race, corrupted artifact, state incompatibility, cancelled operation, fallback exhaustion, canary stability and persisted restart recovery. Distinguish routing-only swap (target zero listener interruption) from host restart (different guarantee).
