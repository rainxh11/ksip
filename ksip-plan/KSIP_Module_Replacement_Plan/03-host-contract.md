# 03 — Language-neutral WIT contract and host execution

## 1. Design goal

Provide a stable, typed boundary rather than a function-for-function Kamailio ABI. The Rust host implements the contract once. The plan does not create language SDKs. Wasmtime and the WebAssembly Component Model are the recommended starting point; validate compiler/runtime compatibility in a small ABI conformance milestone. A guest that cannot satisfy the selected artifact format/contract is not supported simply because its language offers some WASM compilation target.

## 2. Capability inventory

| Capability (conceptual interface) | Responsibility | Module families |
|---|---|---|
| ksip:sip/message | Read typed request/response, headers, URI; stage safe edits. | pv, siputils, textops |
| ksip:sip/transaction | Inspect transaction/branch, forward/reply/fail; cancel semantics are native. | tm, tmx, sl |
| ksip:sip/dialog | Inspect scope, typed metadata, lifecycle. | dialog, dlgs |
| ksip:sip/registrar | Apply validated registration, lookup eligible bindings, receive committed events. | registrar, usrloc |
| ksip:sip/transport | Connection, received source, flow and selected socket info; constrained options. | tcpops, outbound, nathelper |
| ksip:sip/deferred | Wait on triggers, resume context, append branches. | tsilo, async |
| ksip:sip/subscription | Subscription/publication lifecycle, notify. | presence, pua |
| ksip:sip/uac | Controlled outbound SIP request generation and probes. | uac, keepalive |
| ksip:routing/destinations | Pool snapshots, health, load/reservation and failover primitives. | dispatcher |
| ksip:routing/resolver | Native SIP URI/DNS resolution. | enum, dnssec |
| ksip:media/session | Offer, answer, delete, query; branch/dialog relay handles. | rtpengine, rtpproxy |
| ksip:media/sdp | Structured SDP parsing/editing and serialization. | sdpops |
| ksip:security/auth | Digest challenge and verify, identity checks, opaque key access. | auth, auth_db |
| ksip:security/policy | ACL, quotas, rate limits and scoped permission checks. | permissions, pike, ratelimit |
| ksip:storage/kv | Namespaced shared state, TTL, CAS, atomic counters. | htable |
| ksip:storage/sql | Named pools, typed parameters and bounded queries. | db_*, sqlops |
| ksip:storage/cache | Constrained external cache access. | Redis/Memcached |
| ksip:security/secrets | Opaque authorized signing/verification, no arbitrary secret reads. | crypto, auth_xkeys |
| ksip:network/http | Authorized peer API requests and async result events. | http_client |
| ksip:runtime/events | Publish/subscribe policy events, durable integration where required. | evapi, dmq, mqueue |
| ksip:runtime/timer | Deadlines and timer callbacks. | rtimer, ptimer |
| ksip:runtime/config | Immutable configuration snapshot and tenant/application data. | cfg_db, cfg_rpc |
| ksip:runtime/telemetry | Structured logs, metrics, trace correlation, accounting. | xlog, acc, statistics |
 
Names above show interface organization; a real WIT package groups interfaces into valid package namespaces. Do not expose all capabilities to every component by default. Host operations should be consolidated if their permissions and semantics are the same.

## 3. Data model and resource handles

- Define SIP Method as extensible token or discriminated known/custom type; do not reject extension methods merely because they are unknown.
- SIP URI representation must retain scheme, optional user, host, port, URI parameters and relevant headers; correct IPv6 and escaping, explicit normalization for lookup only.
- Preserve ordered repeated headers and names with case-insensitive lookup; structured views for Via, Route, Record-Route, From/To, Contact, Call-ID, CSeq, Max-Forwards, Authorization, Content-Type, Path and SIP Identity where needed.
- Message body is bytes with content type and explicit limits; parser/editor updates Content-Length and framing at serialization.
- Source metadata contains transport, received endpoint, trusted local listener, connection/flow handles; never trust a guest-supplied source address as observed peer identity.
- Transaction, dialog, branch, media session, config snapshot, secret and job resources are opaque. Resources carry host tenant, owner, generation/epoch, permissions and lifecycle; check on every host call.
- WIT resource handles are invocation/store-local. A persistent logical ID in application metadata does not authorize access; on resume host creates fresh scoped handles for the event. Never serialize raw runtime resource handles into continuation state.
- Return typed outcomes, structured status and bounded diagnostic fields. Do not require stringly typed command names or expose arbitrary native pointers. Header names, URI values, service names and extension tokens naturally remain strings where appropriate.

## 4. Proposal sketch (NOT a compiled ABI)

The following deliberately partial WIT-like example demonstrates data flow. Finalize exact syntax and package version only after running the chosen WIT parser/binding generator and host ABI tests. A component may import the capabilities it is granted and export a handler accepting event context.

```wit
package ksip:routing@0.1.0;

interface model {
    record identity {
        tenant: string,
        aor: string,
    }
    record destination {
        uri: string,
        pool: option<string>,
    }
    record response {
        code: u16,
        reason: string,
    }
    enum trigger-kind {
        contact-registered,
        operation-completed,
        timer,
        external-event,
        branch-failed,
    }
    record deferred-wait {
        trigger: trigger-kind,
        identity: option<identity>,
        deadline-ms: u64,
        continuation: string,
        state: list<u8>,
    }
    variant outcome {
        forward(list<destination>),
        reply(response),
        defer(deferred-wait),
        drop,
        no-op,
    }
    enum error-code {
        denied,
        invalid,
        unavailable,
        timeout,
        conflict,
        expired,
        quota-exceeded,
        unsupported,
        internal,
    }
}

interface handler {
    use model.{outcome, error-code};
    // Actual event payload and scoped resources will be typed per callback.
    handle-event: func(event-id: string) -> result<outcome, error-code>;
}

world routing {
    export handler;
}
```

This sketch intentionally omits concrete imports, headers, edits, effects, event variants and complete resources; it must not be copied as if production-ready. In the final contract the event must carry authorized context resources, not require arbitrary lookup by event ID. A named continuation identifier is a stable application callback ID, not a new scripting DSL. A relative timeout is bounded by the actual remaining native deadline.

## 5. Events and decision model

| Event | Minimum context | Allowed decision examples |
|---|---|---|
| incoming-request | Message view, tenant/trust, transaction if present, config | forward, local reply, defer, explicit drop if legal |
| branch-before-send | Transaction, branch, selected target, staged message | authorized edits, choose media policy, reject branch |
| response-received | Validated response, branch and transaction | edits, media policy, native forwarding selection constraints |
| branch-failed / transaction-failure | Native failure classification, remaining deadline, tried destinations | retry permitted branch or select final response, defer if legal |
| contact-registered / updated / expired | Committed binding, AoR, binding revision, source owner | policy-triggered late branch, delivery job |
| deferred-resume | Fresh transaction handle, trigger payload, pinned state | append, forward/reply, re-defer within limits |
| deferred-timeout / cancelled | terminal reason or remaining legal recovery operations | cleanup/log; no new branch for cancelled/terminal transaction |
| operation-completed | Operation outcome, idempotency key, context | apply result if owner/event still valid |
| dialog state/termination | Dialog ID, lifecycle, authorized metadata | billing, cleanup, external notifications |
| timer / external event | Source, schema/version, idempotency key | allowed background actions |
| lifecycle validate/start/drain | Component config, limited capabilities | declare compatibility, reject config; no SIP side effects during validation |

The Rust host determines event legality and state transitions. Guest outcomes may request effects, but not bypass the transaction FSM.

## 6. Async execution without retained guest stack

A WASM invocation may complete quickly and return a deferred operation with continuation ID, bounded serialized state and deadline. The host starts/schedules I/O, stores correlation and dispatches a later event. Do not assume language-native async works transparently across WASM toolchains. A supported asynchronous ABI may later optimize short calls, but the durable continuation model remains explicit, language-neutral, reload-safe and testable.

No event may cause unbounded recursive resumption. Queue callback work with backpressure; enforce maximum continuations per transaction and total deadline. Drop or compensate late I/O results following terminal state. Do not block a SIP receive thread on external I/O.

## 7. Side effects and recovery

| Kind | Approach |
|---|---|
| Pure reads / calculations | Snapshot reads; validate versions if outcome commits against mutable state. |
| Header/URI edits, planned destinations | Stage in invocation, validate before serialization. |
| Transaction state update + outbox entry | Atomically record decision and queue intent in the owning subsystem where feasible. |
| Network send, media allocation, database write, push, broker publish | Irreversible/external effects; use effect IDs, delivery records, idempotency where provider supports it, compensation when justified. |
| Failure after effect | Resume from committed state; avoid re-running original action blindly. Distinguish unknown outcome from confirmed failure. |

Do not promise universal atomicity across SIP socket writes, databases and brokers. Use an explicit commit boundary and at-least-once delivery plus deduplication where appropriate. For ambiguous network writes do not treat a timeout as proof the peer did not receive the request.

## 8. Sandbox and contract validation

- Validate component format, ABI major/minor version and declared permissions before load.
- Grant named pools/services and per-tenant paths rather than arbitrary network, file or OS access.
- Use memory/table/instance limits, fuel and/or epoch interruption, wall-clock timeout, bounded host call deadlines, output quotas and concurrency limits. Fuel does not itself bound external I/O.
- Pool safely or instantiate per invocation as measured. Reset mutable guest state; avoid cross-tenant instance reuse without isolation proof.
- Reject malformed returned values, unauthorized operation, invalid SIP status/method transitions and oversized state.
- Log structured trap details with generation/event ID and sanitized error category, not confidential state.
- Bindings compatibility policy: major change incompatible; minor additions may be accepted only if component imports, resource model and host semantics are compatible; test actual ABI shape.
- Require ABI conformance tests for handles, stale handles, wrong tenant, unknown methods, oversized values, duplicate effects, trap, interruption and old/new version rejection.
