# 06 — External effects, fallback, resource lifecycle and hot reload

## 1. Why this changes fallback

Original KSIP architecture stages native SIP changes before committing forward/reply/etc. Direct external networking adds effects which are invisible at business-protocol level to Rust. If a guest already wrote to Redis, charged a customer via REST, committed SQL or published a broker message, a trap cannot roll it back. Re-running the original request in fallback can double-charge or duplicate writes even if no SIP INVITE has yet been sent.

Distinguish local staged state from external operations:
- Pure read/calculation or staged native edits: discard before commit if failed.
- Native SIP effect after validation/commit: record attempt and outcome via original native owner; no blind replay.
- Managed external read/write: assign operation/effect IDs before attempt; trusted service semantic contract may classify read-only, confirmed pre-send failure or idempotent replay; otherwise potential write.
- Direct TCP/UDP or guest-run protocol: host can see connection/bytes/timing, not whether server committed a logical mutation. Conservatively mark effect risk before permitting effectful access (including connect/exchange where a service can have effects). Do not wait until a post-write callback to mark. A trap after permission granted may be unknown.
- WASI HTTP: host observes method, authorized origin and result when mediated. Method alone is not proof of idempotence/side-effect freedom; only approved endpoint semantic contract can establish safe replay. If guest can also access raw TCP to same endpoint, do not apply HTTP-only semantics to it.
- Explicit deferred job: record committed intent and owner before job starts and correlate outcome. Network/DB cannot share atomic transaction with native SIP socket send.

## 2. Effect tracking state machine

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Rejected: denied / cancel before intent
    Proposed --> CommittedIntent: authorized and staged
    CommittedIntent --> NotAttempted: canceled before attempt
    CommittedIntent --> Attempting: record marker BEFORE dispatch
    Attempting --> ConfirmedSuccess: reliable result with defined semantics
    Attempting --> ConfirmedFailure: provider proves no effect
    Attempting --> Unknown: timeout / trap / ambiguous remote result
    ConfirmedSuccess --> [*]
    ConfirmedFailure --> [*]
    Unknown --> Reconciled: provider status / idempotent lookup
    Reconciled --> [*]
    Rejected --> [*]
    NotAttempted --> [*]
```

This is an operation tracking model, not a proof of distributed atomicity. For standard direct socket access, tracking is conservative invocation/connection/attempt-level rather than fictitious DB transaction records. Use a journal bounded by lifetime/quota; persistent outbox/durable operation tracking for business effects that must survive process failures, otherwise explicitly state crash-loss window. Idempotency IDs must remain stable for same intent and not derived solely from Call-ID (forks, tenant collisions, different operation types). Include tenant, owner, logical operation and idempotency contract. Reconcile ambiguous writes via provider status lookup or explicit compensation; ensure authorization and dedupe. Recovery must not trigger further effects from a canceled SIP transaction unless an independently authorized durable job/compensation requires it.

## 3. Fallback decision matrix

| Failure and known effects | Native recovery / fallback |
|---|---|
| Guest fails before any external access or committed SIP effect | Discard local staged changes, compatible known-good fallback can execute original event once under budget. |
| Trusted, strictly read-only operation completed with no mutation contract | May use bounded compatible fallback if still legal; use cached result if authorized and relevant. |
| Verified denial or connect failure before any effect | Fallback eligible only if owner proves no other effect risk. |
| Direct potentially effectful access attempted or uncertain outcome | No automatic replay in original fallback. Preserve effect marker, invoke explicitly side-effect-safe compatible recovery or legal native failure. |
| Managed write committed or outcome unknown | Use operation journal and provider idempotency/status where supported; no blind retry or rerun. |
| Native SIP branch already sent | Continue from actual transaction/branch state, not new independent forward. |
| CANCEL/timeout/terminal | No routing restart, native cleanup and reconcile external effect if needed. |
| No compatible recovery handler | Safe native legal failure if response possible, no new unauthorized operation. |

Host tracks monotonic state: once an irreversible/unknown marker appears, guest cannot clear it by returning "read-only" or resolve unknown via its own assertion. Safe fallback can be a separate restricted capability profile (e.g. no write-capable external operations) and state-aware handler. Limit primary/fallback attempts and recursion. Even nominally idempotent HTTP methods need provider contract for semantic replay. No assumption external effects automatically roll back when Wasmtime Store is dropped.

### Example: credit check vs credit charge

Lookup balance (read contract) can be retried within deadline if explicit policy permits. Charge with idempotency key must be recorded, send once, classify response; on timeout don't automatically charge again. Provider status or same idempotency key replay is safe only when provider guarantees dedupe semantics. If call canceled, reservation release/refund can be separate explicit compensation, not assumed rollback. For direct client with opaque encrypted traffic, fallback may not know which operation was made, so prefer managed billing integration/outbox for critical writes or explicit application-owned idempotency with conservative host fallback.

## 4. Hot reload and pool generations

```mermaid
sequenceDiagram
    participant N as Native runtime
    participant W1 as Guest generation 1
    participant P as Shared managed pool epoch A
    participant W2 as Guest generation 2
    N->>W1: INVITE event
    W1->>P: Async query (lease)
    Note over N: Publish compatible v2 and config snapshot
    N->>W2: New INVITE
    W2->>P: Compatible service query
    P-->>W1: Existing query result
    W1-->>N: Outcome under v1 context
    P-->>W2: Result
    W2-->>N: Outcome
    Note over N,P: v1 retires after last pin; pool A retained if compatible
```

- Compile and validate candidate imports, WIT/WASI compatibility, service refs, permissions, secret refs, limits and new adapters before atomic publish. Invalid config preserves old active pointer. Unreachable optional service reports degraded rather than invalidating routing core.
- Transaction and async invocation keep generation and immutable routing config snapshot. Managed service registry/pool version referenced by logical identity and compatible service configuration. Identical authorized pool may be shared; different endpoint/TLS/credential/tenant/principal creates new pool epoch. Do not mutate old pool in place in a way that changes security semantics.
- Direct socket resources/HTTP streams belong to specific Store. May remain during its bounded async wait; no transfer across instances, no serializing connection handles, no assumption connections survive instance eviction. If a Store pool is used, reset/isolation and resource-close behavior proven; baseline release all direct resources at invocation completion.
- Old generation can drain while new requests use new policy. Deferred job keeps native intent and generation, not live guest Store. Pool leases end on result/cancel/timeout (driver-specific cleanup). Release generation pins only after dependent callback and resource lifetimes end.
- Current security restrictions and emergency revocation override pinned snapshots. Tighten permissions or rotate compromised credential: deny new operations, revoke affected resources and close/cancel active connections/jobs according to policy, mark unknown effects. Existing authorized old operation not automatically allowed indefinitely. New generation permission expansion does not grant old one more. Treat old snapshot as ceiling intersect current authority.
- Bound retained generations, pool epochs, Stores, idle connections, pending operations/results; when cap reached reject further reload or drain safely. Never forcibly remove old generation without explicit native recovery and cleanup. Rollback pointer doesn't roll back external writes, state schemas or credential epochs. Reject incompatible shared state schema migration without planned compatibility.
- Process crash is not guest hot reload. Durable external DB state may survive, not live TCP or transaction; owner epoch prevents stale callbacks. Do not claim seamless HA.

## 5. Tests

Pre-effect trap safe fallback; direct TCP/WASI HTTP attempt then trap unknown marker, no duplicate charge; managed SQL commit followed by guest trap; Redis INCR timeout ambiguity; provider idempotency/reconciliation; CANCEL before/after intent; mutation denied before actual connect; retransmit not re-run; old/new generation with same pool vs changed credential new pool; old direct socket closes with Store; revoked policy stops old generation operation; failed candidate preserves active state; repeated reload cap; timeout/trap leak test and concurrent unaffected calls. Assert effect counters and actual mock/DB values, not only returned status.
