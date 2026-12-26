# 04 — TSILO replacement: deferred transactions and late forking

## 1. Existing semantics and goal

Kamailio TSILO indexes active transactions by request URI/AoR, retains links to TM transactions, and appends additional destination branches later. Registrar contact lookup can supply those branches; stored references are removed upon transaction destruction. TSILO is not the same as established-call parking or offline SIP MESSAGE storage (MSILO).

Implement a general host-managed DeferredTransactionManager that consolidates TSILO, TMX suspension/continuation, ASYNC, scheduled events and async I/O completion. WASM chooses when to wait, what trigger to use, who may receive branches and how to handle timeout. Rust is the authoritative transaction owner.

## 2. Example flow

```mermaid
sequenceDiagram
    participant A as Caller
    participant K as KSIP (Rust host)
    participant W as Routing WASM
    participant P as Push service
    participant B as Mobile SIP client
    A->>K: INVITE
    K-->>A: 100 Trying (as appropriate)
    K->>W: Invite event
    W->>K: Lookup contacts / decide to wait
    W-->>K: Defer until eligible registration + push intent
    Note over K: Commit wait, index, deadline and push intent
    Note over W: Invocation finishes; no live guest stack
    K->>P: Idempotent wake request
    P-->>B: Notification
    B->>K: REGISTER (authentication as needed)
    K-->>B: REGISTER 200 OK after commit
    K->>W: Deferred resume with authorized binding
    W-->>K: Append eligible branch
    K->>B: INVITE on new branch
    B-->>K: 180 Ringing
    K-->>A: 180 Ringing
    B-->>K: 200 OK
    K-->>A: 200 OK
    A->>K: ACK (according to route set)
    K->>B: ACK
```

Simplified signaling shown; challenges, retransmissions, SDP/media, dialogs and error cases omitted. A live branch may already exist; additional contacts can be added while the transaction permits new branches. The host must not discard a successful response from a pre-existing branch because another branch won first.

## 3. Model

Illustrative Rust host data (not compilable production definitions):

```rust
struct DeferredTransaction {
    transaction_id: TransactionId,
    owner: NodeId,
    owner_epoch: u64,
    generation: GenerationId,
    config_snapshot: ConfigSnapshotId,
    tenant: TenantId,
    trigger: ResumeTrigger,
    deadline: Instant,
    continuation: ContinuationId,
    state_schema: StateSchemaVersion,
    app_state: Vec<u8>,
    known_branches: Vec<BranchId>,
    wait_revision: u64,
}
```

Store only metadata and a validated reference to the actual transaction in the native transaction store. Index by canonical tenant + AoR, operation ID, timer ID, external-event correlation or branch ID. User part normalization is explicit; do not collapse distinct AoRs/domains/tenants. Use generation pins, resource quotas, monotonic timestamps, per-trigger revision, and a bounded event dedupe structure. Clean all indexes on terminal state and store teardown.

## 4. Module-to-effect mapping

| Kamailio operation | Proposed host equivalent | Required semantics |
|---|---|---|
| ts_store | defer / watch-identity | Retain/index active transaction with deadline. |
| ts_append | append-registered-contacts | Resolve eligible live contacts and attempt append to matching waiting transactions. |
| ts_append_by_contact | append-contact | Only selected committed binding. |
| ts_append_to | append-branches(transaction, ...) | Target one authorized live transaction. |
| ts_append_branches | append-branches-for-identity | Add validated supplied destinations to matching transaction owners. |
| ts.dump | ksipctl transactions deferred list | Paginated redacted inspection. |
| ts.lookup | ksipctl transactions deferred find | Tenant-scoped AoR filter. |
| t_suspend | defer/suspend | Finish invocation, retain state, schedule trigger. |
| t_continue | resume | Schedule fresh bounded invocation with pinned generation and fresh resources. |

Names are conceptual. Use structured API types, not numeric TM index/label pairs or route-block string names as a DSL. See host-contract document.

## 5. State machine and races

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> Waiting: Commit wait
    Waiting --> ResumeQueued: Trigger matched
    ResumeQueued --> Active: Validate resume and append
    Active --> Waiting: Re-arm if policy permits
    Waiting --> Terminal: CANCEL, timeout or transaction ends
    ResumeQueued --> Terminal: Cancel/expiry wins before commit
    Active --> Terminal: Native transaction terminates
    Terminal --> [*]: Remove indexes and release pins
```

This is the wait manager's lifecycle, not an RFC INVITE transaction state machine. Waiting can coexist with active client branches. A transaction can have multiple distinct wait triggers only if the design explicitly supports quota, ordering and ownership. For initial release, require one primary wait per transaction, allow repeated eligible registration events while waiting for late branches, and define when the wait is closed.

### Atomic lookup + watch

1. Read current contact snapshot and revision for the tenant/AoR.
2. Guest proposes deferred wait based on absence or policy-defined insufficiency of eligible contacts.
3. Within a serialized registration/transaction event ordering scheme, register the watcher, record wait revision, recheck contacts/events since prior snapshot. Do not await I/O while holding locks.
4. If an eligible contact appeared in the gap, schedule immediate resume from committed state instead of waiting for a future REGISTER.
5. Commit wait, indexes, generation pin and push intent before emitting push.
6. Registrar commits authenticated binding changes and emits versioned ContactRegistered/Updated event. Refreshes, deregistration, expiry and unsupported contacts are evaluated correctly; only valid eligible bindings add branches.
7. Node-local owner serializes resume with CANCEL, branch results, expiry and timeout. Validate state, deadline, tenant, current binding revision/flow and dedupe key immediately before committing branch.
8. Deduplicate by transaction + binding stable identity + branch attempt/policy revision. Multiple contacts may legitimately represent distinct branches. Do not equate address string alone with a stable contact binding.
9. Close waits when policy no longer permits further forking, after timeout, at cancellation, or at transaction termination. Release memory/index records and generation pin exactly once.

### Competing events

| Race or failure | Required behavior |
|---|---|
| REGISTER before/during wait commit | Atomic subscribe/recheck prevents lost wake. |
| Duplicate registration delivery | Same eligible binding/attempt adds at most one new branch. |
| Contact refresh or update | Distinguish refresh from newly eligible branch; revalidate latest revision. |
| Many devices register together | Apply contact/method/q ordering and branch/tenant limits; no unbounded fan-out. |
| CANCEL before push/registration/resume | Native CANCEL wins if legal; no new branch after cancellation; cancel active branches as required. |
| Timeout race | Monotonic owner deadline, deterministic transition; expired wait cannot revive transaction. |
| Another branch succeeds | Stop new branch insertion as appropriate; preserve native handling of late successful replies. |
| Final negative result while waiting | Native transaction engine honors deliberate wait policy but never violate SIP timer/final response semantics. |
| Contact expiry after event | Revalidate before send; skip stale contacts. |
| Push transport retries / uncertainty | Stable intent ID; suppress duplicate work where supported; track ambiguous outcome. |
| WASM trap during resume | Preserve native state; compatible fallback with committed-effect awareness, or safe native termination when legal. |
| Cross-node registration | Route versioned event to owner; dedupe and reject stale owner epoch. |
| Host process fails | Without explicit live transaction replication, pending in-memory transaction is lost; report this limitation; guest hot-swap is not process restart HA. |

## 6. Generalized triggers

| Trigger | Use |
|---|---|
| contact registered/updated | Wake mobile applications, add late contact branches. |
| operation completed (HTTP/SQL/identity/credit) | External policy or account lookup. |
| timer/deadline | Staggered routing, bounded delay, expiry. |
| destination health change | Bounded wait for route recovery (not indefinite). |
| external event | Application authorization or signaling workflow. |
| branch failure | Alternative provider or failover policy within native transaction. |

Each event carries correlation ID, owner, trigger kind, revision and bounded data. On duplicate/late result, host drops or routes to cleanup as appropriate. Enforce maximum defer duration, wait count, pending per AoR/tenant/node, queued resumes, state bytes, retries and outstanding external calls. Do not hold a SIP message worker occupied for the waiting interval.

## 7. Language-neutral example policy

```text
ON incoming INVITE:
  verify origin/tenant and any required admission policy
  identity = canonical target AoR
  eligible = registrar.lookup(identity)
  IF eligible is not empty: return forward(eligible)
  IF no trusted known push binding: return appropriate temporary failure
  return defer(
      trigger = contact-registered(identity),
      deadline = min(policy wait, remaining SIP transaction deadline),
      continuation = deliver-invite,
      state = bounded versioned metadata,
      post-commit effect = wake-device(push destination, idempotency key)
  )

ON deferred resume:
  revalidate live transaction and binding
  reject duplicates, stale/expired/mismatched tenant contacts
  return append eligible branch(es) under policy

ON timeout:
  if transaction can still issue a final response choose configured unavailable/timeout policy
  otherwise perform cleanup only
```

No new SDK or concrete guest project is required. For developer tests use a small conformance fixture returning typed outcomes.

## 8. Push and MSILO boundaries

Store push tokens through a trusted registration/device workflow and treat tokens as sensitive. A push does not prove the recipient registered; only committed eligible binding does. Push send and SIP branch creation are independent effects. Respect the native transaction deadline, upstream timeout and RFC SIP push behavior where targeted. MSILO queues SIP MESSAGE content durably and delivers to available users later; it is not implemented by retaining an INVITE for hours. Established-call parking belongs to a PBX/media or explicit B2BUA feature.

## 9. Required acceptance

Pass offline recipient/wake/register, already registered, registration race, repeated REGISTER, multi-contact and existing-fork scenarios; no leaked wait/index/pin after dead transaction; cancellation and timeout race; duplicate INVITE push dedupe; same AoR different tenants; old generation resumes after reload; fallback before and after commit; multi-node registration with owner routing. See 10-testing-plan.md for detailed assertions.
