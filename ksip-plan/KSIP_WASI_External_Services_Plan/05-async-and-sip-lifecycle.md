# 05 — Async execution, deadlines, transaction ownership

## 1. Three execution models

| Model | Host worker while waiting | Guest instance | Recommended use |
|---|---|---|---|
| Blocking sync external I/O | Occupied | Retained | Not allowed on SIP/async executor; avoid or isolate only with bounded worker if unavoidable. |
| Async invocation (WASI or managed calls) | Yielded when runtime/host operations support async | Retained until return/cancel | Ordinary short REST/DB/cache work, native-language programming style. |
| Explicit native continuation | Available | Invocation released after commit | Long external request/wait, mobile push, deferred branches, backend events, timers. |

Plain async does not release Store memory. Wasmtime may suspend CPU execution/fiber and await I/O; a supported toolchain can expose normal async or a synchronous-looking blocking guest call that is host-async. A long-running guest with network call can still pin generation and exhaust instance pool. Support both modes; don't require every 5 ms cache read to turn into a routing continuation, nor hold thousands of Stores waiting for a REGISTER.

## 2. Native event scheduling

Use existing transaction owner actor or equivalent serial state boundary. On ingress validate/match/retransmits first. New route event captures immutable SIP metadata/config/generation and scoped context. Host reserves invocation permit before starting; never hold transaction lock across await, and owner must remain responsive to CANCEL/timers/replies while guest awaits. Offload guest call onto executor lane with fairness, memory quotas and independent core capacity. Incoming retransmissions stay native; they must not create new REST/DB operations.

```mermaid
sequenceDiagram
    participant U as Caller
    participant N as Native SIP owner
    participant W as WASM invocation v42
    participant S as REST / SQL / Redis
    U->>N: INVITE
    N-->>U: 100 Trying if appropriate
    N->>W: Snapshot and scoped handles
    W->>S: Async permitted call through WASI or managed host
    Note over N,W: Guest suspended; native owner can process other events
    S-->>W: Result or typed failure
    W-->>N: Route outcome + staged edits
    N->>N: Revalidate transaction/deadline/effect state
    N-->>U: Forwarded signaling / legal final response
```

The forward itself is normally to a downstream peer (not shown); response shown represents resulting signaling, not guaranteed immediate final reply. Mark actual local send only on native TX. A result can arrive after CANCEL or timeout; owner rejects stale commit and cleans up. Reserve SIP transaction early enough per role to match CANCEL/retransmissions; no fabricated 100/200 after terminal. Protocol timers independent of guest. ACK/other native processing must not be stalled while waiting.

## 3. Deadline model

Use monotonic absolute deadlines native transaction/branch, per-route event, total invocation, per-operation, queue wait and separate DNS/connect/TLS/pool/query/read/write. Effective deadline = minimum of remaining native transaction deadline, invocation cap, service cap, tenant budget; never extend transaction timer due to a request timeout. CPU execution budget (fuel/epoch/interruption) distinct from wall-clock I/O deadline; budget CPU while executing, cap wall elapsed including suspension. Native SIP timers/retransmission rules set according to RFC and role; no universal fixed timeout assumed. Use existing configured limits. Clamp all guest timeout requests. Avoid indefinite retry; retry count and backoff included in same deadline. Cancel pending work rather than start when no time remains. Ensure timeout response appropriate to SIP state and routing policy; no second final.

Use independent cancellation token owned by transaction/event; owner signal on terminal/cancel, deadline, revocation, shutdown. Need cancellation propagation at host import, async driver/network, result pipeline; close streams/futures/sockets as safe, release resource/budget and mark unknown side effects. Cancel cannot guarantee peer stopped processing. Ensure CPU guest trap/interrupt path cleans up without rerunning unauthorized calls. When host library noninterruptible, bounded isolated work pool and explicit outstanding count; never wait on critical SIP loop.

## 4. Explicit continuation model

For long operations use existing DeferredTransactionManager. Commit wait intent (trigger = operation completion, timer, registered contact, external event), bounded serialized state schema, operation ID, owner epoch, routing generation, deadline and effect plan. Start managed async job only after commit; record before attempt (outbox where critical). Guest invocation returns and Store may be released. Job is host owned, not a future pointer in guest. Completion event contains typed result/unknown status and correlation, fresh scoped resource handles under pinned compatible generation. Native owner handles duplicate/out-of-order/late events exactly once logically under owner lock/actor state, validates deadline, still active transaction, authorization and version. Release queued result, wait records and generation refs on terminal. If no valid result by deadline, legal timeout recovery. Cap attempts/defer count, pending jobs/results bytes, waits per AoR/tenant. Do not support deferred arbitrary raw TCP sockets as serialized state; finish direct call inside active async invocation or arrange approved external job via host service. Native long wait can be canceled before start; no effect after terminal unless independent durable job contract expressly permits.

```mermaid
sequenceDiagram
    participant T as SIP owner
    participant W as Guest gen A
    participant J as Native job registry
    participant S as External service
    T->>W: Route event
    W-->>T: Defer with operation intent and state
    T->>J: Atomic wait/intent commit
    Note over W: Invocation releases Store
    J->>S: Start bounded operation
    Note over T: New gen B deployed, existing A pinned
    S-->>J: Result
    J->>T: Completion with owner epoch / operation ID
    T->>W: Fresh invocation gen A (if still legal)
    W-->>T: Outcome
    T->>T: Native validate/commit/cleanup
```

## 5. Race outcomes

| Race | Required action |
|---|---|
| CANCEL before operation begins | Suppress pending job, process native CANCEL, no later branch. |
| CANCEL while I/O active | Signal cancellation/close as supported; may be unknown remote write; no branch after cancel. |
| DB/HTTP result after timeout | Drop/record terminal outcome; compensation only under explicit service contract; no transaction revival. |
| Retransmitted INVITE | Native matching and existing operation; no re-run of external lookup or write solely because of retransmission. |
| Branch answers while other continuation waits | Stop prohibited appending; preserve native handling of already-created 2xx. |
| Guest trap while async call pending | Cancel/revoke handles, mark uncertain; choose fallback only compatible with effects. |
| Owner migrated/restarted | Reject stale epoch; no assumption live SIP transaction/Store restored. |
| Reload while async call suspended | Retain old Store/gen/config; new requests v2; latest revocation can still terminate unsafe access. |

## 6. Admission and fairness

Bound resident and waiting Stores by bytes and count, per-app/tenant and process; cap quota for ordinary async calls so registry has capacity for new requests and continuations. Separate core protocol work from guest/network executor capacity. Use bounded queue with deadline-aware fair scheduling; reserve small capacity for correlated recovery/cleanup, not allow unbounded waiting. When overload reject/degrade eligible new work via explicit SIP policy, not stall network receive path. Handle output buffers and result bytes under admission. No use of long waits as workaround to bypass total transaction deadlines.

Record per-operation queue/acquire/connect/external timing separately, guest CPU/active vs wait, retained instance count, native timer delay. Simulate slow external services under simultaneous unrelated calls to prove independence. Verify with actual runtime cancellation and resource teardown; no performance assumption based solely on async syntax.
