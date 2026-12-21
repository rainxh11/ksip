# 04 — State, scheduling, asynchronous services and effect safety

## 1. Ownership and state scopes

Important state lives in Rust or an explicit persistent service, never authoritative WASM linear memory. Guest instance may vanish on trap, upgrade or pool recycle. Internal typed Rust state holds SIP transaction/branch/dialog/registration protocol metadata; guest state is a namespaced byte payload with explicit schema/version and limits.

| Scope | Lifetime / cleanup | Use |
|---|---|---|
| invocation | return/trap | locals, overlay, temporary resources |
| transaction | native state machine termination + retention | selected route, retries, auth result, continuation |
| dialog | until protocol/lifetime expiration | affinity, media session ID, custom data |
| registration | contact expiry/removal | push metadata, connection ID |
| application | declared TTL and namespace | counters, rate policy, safe cache |
| distributed | store-defined consistency/lease | replicated contacts, shared routing state |
| persistent | explicit retention | subscriber data, accounting |

State key includes tenant/application/scope/entity ID and schema version. APIs get/put/delete/CAS, atomic increment, bounded list and TTL. CAS uses revision, not guest wall clock. Limit keys, value sizes, per-tenant bytes and expiration. Never expose arbitrary global keyspace. Cleanup on termination, TTL, cancellation; metrics for leaks. Distributed contact store must define consistency and conflict resolution, clock skew, owner fencing and flow ownership. A Redis replica does not make a live SIP connection transferable to another node. Document crash recovery and exactly which state survives restart.

## 2. Event ordering and concurrency

Each transaction has a revision and serialized event queue. Transport matching may process protocol-only events and CANCEL while routing awaits I/O. Capture event + revision, release native locks, execute guest, reacquire scheduler for commit; reject stale decision if cancellation/state changed. No reentrant callbacks on same Store. Dialog and registration updates may contend across transactions; use atomic repository operations and unique IDs, never hold cross-scope locks during guest execution. Implement fake monotonic clock for protocol tests. Wall time is diagnostic, monotonic time drives deadlines; persistent expiry conversion explicitly handles restart/skew. Bounded queues with per-source fairness and prioritized transaction timer/CANCEL processing. Cancellation and timeout are events, not arbitrary guest thread interruption of native protocol state.

![Worker architecture](../diagrams/08-workers.svg)

## 3. Explicit continuations (initial portable async model)

Do not block ingress workers on HTTP/DB/Redis/push. Model guest execution as short event handlers. Guest returns a `suspend` decision containing operation specification (named capability, bounded arguments), opaque continuation bytes with schema/version, requested deadline. Host validates and commits pending operation record, then initiates async I/O in Tokio. Guest instance is released. Native timer/state owns pending work. Completion invokes pinned generation `on-event` with operation ID, bounded result, continuation and transaction revision. Guest can perform another continuation or final decision. If native protocol deadline is earlier than requested, clamp/reject. No indefinite waiting, no retained borrowed handles.

![Asynchronous continuation](../diagrams/06-async.svg)

### Required lifecycle

`Created -> Scheduled -> InFlight -> Completed | TimedOut | Cancelled | Indeterminate -> Delivered | Ignored -> Reaped`.

Operation ID unique per transaction/event/effect ordinal; pending record includes generation, config digest, transaction/dialog ID, expected revision, deadline, cancellation token, effect class, idempotency key, result retention and schema. Use compare-and-swap on completion vs timeout/cancel. At most one logical delivery accepted by transaction scheduler; ignore late results, log metrics. Retain deduplication metadata for bounded period. Cancellation of a local future does not guarantee remote operation cancelled; mark ambiguous side effects. Never resume a cancelled INVITE. Use explicit compensation when supported (e.g. delete abandoned RTP session by ID). Do not invent compensation for external operations that cannot be undone.

### Named services

HTTP: allowlisted origin/path/method, controlled headers, redirects disabled or revalidated, SSRF/DNS rebinding defenses, TLS verification, bounded body/time, concurrency/rate limits. SQL: named pool, parameterized query or named statement, typed results, row limit, deadlines, write permissions. Redis: typed commands/allowed namespace, atomic operations where necessary; no arbitrary administrative commands. DNS: resolver policy, TTL and bounded lookups. Crypto: protected key handle, algorithm policy, no raw secret exposure. RTPengine: host-managed UDP/TCP control client, correlation/retry semantics, session lifetime; guest chooses offer/answer/delete policy. Push: named HTTP capability, native pending transaction and wake-up correlation, per-contact tokens and replay protection; cancellation races covered by tests.

For later languages supporting async component ABI, offer idiomatic `await` while preserving same operation IDs/deadlines/effect rules. Suspended guest stack consumes instance resources; benchmark versus explicit continuations and do not promise universal support.

## 4. Action journal and commit

![Safe fallback](../diagrams/07-fallback.svg)

Transaction action overlay has base state revision, staged request/response edits, native state updates, planned branches, reply, and optional external operation. Validate all before publication: permissions, SIP phase, headers/URI/status, no contradictory terminal actions, quotas, cancellation, generation compatibility. Host reads within invocation see overlay. For v0.1 keep terminal decision singular: reply, relay, drop where legal, suspend, or explicit native continue for event types that permit it. Later add bounded multi-branch plan with explicit ordering.

Effect categories:

| Class | Example | Retry behavior |
|---|---|---|
| Pure | header read, local policy calculation | safe replay with original snapshot |
| Staged local | header edit, candidate registration write, state CAS | discard before commit; after commit use event dedup |
| Read external | contact query, HTTP GET if truly read-only | retry only if policy permits, budget and consistency maintained |
| Idempotent external | service with enforced idempotency key | retry same logical operation key if contract guarantees |
| Non-idempotent / uncertain | push POST, accounting write, network send | no blind replay; reconcile or fail safely |

Commit is atomic for native in-memory state under scheduler, not a distributed atomic transaction with SIP sockets or HTTP. Persist an outbox/effect intent if durable operation semantics required; perform I/O using native effect identity. Record states `not-started`, `committed-intent`, `sent/acknowledged`, `unknown` as appropriate. A crash between network send and acknowledgment is inherently ambiguous. Use SIP transaction retransmissions rather than create a new INVITE to recover. Do not claim exactly-once external delivery. Logging/metrics may be immediate bounded diagnostics but tag attempts and do not treat them as business effects.

### Registration example

Lookup credentials via read-only service; suspend and resume. Validate digest/authorization; stage binding update and response. Persist contact changes atomically in repository (or report failure). Only then send 200 OK; retransmission reuses transaction result. If upstream registration must be confirmed before local commit, maintain candidate state and commit on matching downstream success; rollback/expire candidate on failure, cancel or timeout. Never replay registration update blindly during fallback. Later migration tests cover this exact behavior.

## 5. State evolution

State schema in manifest and config generation metadata. Prefer additive compatible fields and expand/contract migration. Versioned readers/writers coexist during drain. Do not rewrite live dialog state in place while v1 still consumes it. Explicit migration command with backup, dry-run, compatibility tests, fencing and rollback policy. Incompatible state change blocks old-generation fallback unless a verified adapter or separate namespace exists. Security revocation may supersede pinned policy; document termination behavior. Test restart, crash between intent and effect, delayed completion, duplicate completion, cancellation race, stale revision, TTL and state schema downgrade.
