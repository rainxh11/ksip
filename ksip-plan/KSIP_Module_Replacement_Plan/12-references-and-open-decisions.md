# 12 — References, assumptions and open decisions

## 1. Source pointers

The catalog summarizes the Kamailio 6.1 stable module index and the documented TSILO, TMX, ASYNC, registrar, dispatcher, media controller and MSILO behavior. Replacement choices and proposed names are original design recommendations. Consult module-specific docs and the actual source configs for exact parameter and route semantics.

- [Kamailio stable module index](https://www.kamailio.org/docs/modules/stable/) — module families and original functionality.
- [TSILO](https://www.kamailio.org/docs/modules/stable/modules/tsilo.html) — stored transaction references, append functions, cleanup.
- [TMX](https://www.kamailio.org/docs/modules/stable/modules/tmx.html) — suspension/continuation and transaction extensions.
- [ASYNC](https://www.kamailio.org/docs/modules/stable/modules/async.html) — async execution behavior.
- [Registrar](https://www.kamailio.org/docs/modules/stable/modules/registrar) — binding and lookup behavior.
- [Dispatcher](https://www.kamailio.org/docs/modules/stable/modules/dispatcher.html) — target sets, selection modes and probing.
- [RTPEngine controller](https://www.kamailio.org/docs/modules/stable/modules/rtpengine.html) — offer/answer/delete/manage operations and negotiation caveats.
- [MSILO](https://www.kamailio.org/docs/modules/stable/modules/msilo.html) — offline message delivery.

Standards anchors for implementation review (not exhaustive; verify updates and errata before implementing):
- [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261) — SIP.
- [RFC 3263](https://www.rfc-editor.org/rfc/rfc3263) — SIP server location.
- [RFC 6026](https://www.rfc-editor.org/rfc/rfc6026) — correction to SIP INVITE transaction handling.
- [RFC 3264](https://www.rfc-editor.org/rfc/rfc3264) — SDP offer/answer.
- [RFC 8866](https://www.rfc-editor.org/rfc/rfc8866) — SDP.
- [RFC 3581](https://www.rfc-editor.org/rfc/rfc3581) — symmetric response routing.
- [RFC 3327](https://www.rfc-editor.org/rfc/rfc3327) — Path.
- [RFC 5626](https://www.rfc-editor.org/rfc/rfc5626) — SIP Outbound.
- [RFC 7118](https://www.rfc-editor.org/rfc/rfc7118) — SIP over WebSocket.
- [RFC 8599](https://www.rfc-editor.org/rfc/rfc8599) — SIP push notifications.
- [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028) — session timers.
- [RFC 8760](https://www.rfc-editor.org/rfc/rfc8760) — SIP digest authentication update.
- [RFC 6665](https://www.rfc-editor.org/rfc/rfc6665) — SIP event notification.
- [RFC 3903](https://www.rfc-editor.org/rfc/rfc3903) — SIP event publication.

Use official current Wasmtime, WIT/Component Model, Rust, RTPEngine, Asterisk, SIPp and storage provider documentation for actual dependency/API versions. This plan deliberately does not freeze those versions before inspecting the target repository.

## 2. Assumptions

- The target is a Rust-native SIP proxy/registrar/access SBC runtime, not an exact port of Kamailio configuration semantics or full B2BUA/IMS platform.
- Routing is executable WASM, configuration is immutable typed data. No language-specific SDKs are added in this plan.
- Common pure application logic lives in guest libraries when compatible; necessary network/state/privilege boundaries are host capabilities.
- RTPEngine and Asterisk remain external tools/services; no new RTP packet engine.
- Native Rust executable owns protocol timers and state; guest hot swapping is independent of server-process failover.
- Recommended configuration and interface names are conceptual. No prior migration package or source config is modified by this archive.
- Prior module descriptions and table categories are maintained, with explicit refinements for late forking vs call parking, side effects, guest resource lifetime and role-specific protocol behavior.
- No runnable server, proven module parity, throughput claims or test run is delivered. The ZIP is the implementation specification.

## 3. Decisions to record during implementation

| Decision | Default recommendation | Require evidence |
|---|---|---|
| SIP library vs own core | Reuse a maintained library only if it meets parser/FSM needs; separate adapter boundary. | Standards, fuzzing, interoperability, licenses. |
| Guest ABI | Component Model/WIT with Wasmtime and minimal fixtures. | Current runtime version, supported features, validation. |
| Async model | Explicit bounded deferred events for long I/O; optimize short operations only after evidence. | Runtime support, worker fairness and cancellation tests. |
| State concurrency | Per-transaction serialized owner or equivalent, sharded repository. | Model/race tests, throughput. |
| SQL/cache | PostgreSQL/Redis initial optional providers where deployment requires. | Repository conventions and deployment needs. |
| Cluster bus | NATS, Redis Streams or chosen existing infra, only after owner model. | Durability/order/dedupe behavior, ops cost. |
| Transport and TLS | Native UDP/TCP/TLS first, WS/WSS for mobile/browser; choose TLS implementation after compatibility review. | Client interoperability, deployment trust policy. |
| Topology | Authenticated tokens for suitable stateless cases, stored mappings where required. | Tamper/failover/route correctness and key rotation. |
| Dialog pinning | Pin stateful callbacks by generation or explicitly implement compatible state handoff. | Long-lived dialogs, drain/retention limits. |
| SIP feature role | Stateful proxy/registrar first; B2BUA features separate scope. | Product requirements and SIP semantics. |
| Effect durability | Native commit + journal/outbox per operation; reconcile external ambiguous effects. | Fault injection and provider idempotency. |
| Fallback | Compatible versioned handler, limited attempts. | No duplicate irreversible effects, incompatible schema rejection. |
| Timeout and rate limits | Initial illustrative values; tune by tests and SLA. | Load profiles and native timer correctness. |
| Language SDK scope | None added. | Separate user approval for any SDK work. |

## 4. Handoff instructions

Give the complete ZIP to Codex with the existing target repository. Ask it to read AGENTS.md and all numbered files, inventory implementation gaps, then complete P0 first with tests. Request a short implementation/status report after each phase. Do not request full module parity in one unreviewed change. The catalog and acceptance matrix can be used to track implementation and progressively mark module behaviors supported.
