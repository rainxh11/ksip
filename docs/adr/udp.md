# Phase 0/1 UDP responder boundary

The initial single-threaded UDP listener runs bounded parsing inline and accepts only the exact local URI `sip:health@localhost` and sends local OPTIONS responses, 483 for exhausted Max-Forwards, or 405 with `Allow: OPTIONS` for other requests. ACK and malformed packets are silent; nonlocal requests are dropped. No request is relayed. Responses go to the datagram source, not an untrusted Via address. The parser must validate all mandatory response headers before any reply. This deliberately narrow implementation has no transactions, timers, retransmission handling, configurable routing, or production readiness. It does not yet use the proposed Tokio transport; this keeps the initial health path deterministic while leaving a future transport replacement necessary for scalability and shutdown semantics. Counters are emitted as bounded structured console log fields, not a metrics endpoint. An in-memory journal is solely a deterministic test boundary, not a durable effect ledger or delivery guarantee. The fake clock and transport interfaces do not claim timer or network coverage.

Responses use a deterministic To tag when none was supplied; this stateless responder is not a general SIP user agent or proxy.



Console logs default to color even when stderr is not a terminal. Set KSIP_LOG_COLOR to always, auto, or never; nonempty NO_COLOR overrides color. CONSOLE_LOG_SHOW_EXTRA_FIELDS accepts true or false and defaults to false. Sampled events and counters contain no raw SIP data.

SIGTERM and SIGINT request shutdown; a 250 ms receive timeout lets the loop observe the request and emit final counters. This only drains the current stateless packet, not transactions or dialogs.

For configured component routing, only final statuses 200, 202, 403, 404, 405, 480, 481, 486, 487, 500, 503 and 603 are emitted; others become 500 because required SIP headers may be unavailable. A 2xx decision is rejected for methods requiring unimplemented transaction, dialog, subscription or registration state (INVITE, REGISTER, SUBSCRIBE, REFER, PRACK, UPDATE, NOTIFY, BYE, CANCEL, PUBLISH and INFO). Unknown extension methods remain guest policy. ACK is silent and unmatched CANCEL gets native 481. A bounded queue expires work after 250 ms and rejects late guest results after 500 ms; overload or invalid actions yield a local 500. Guest edits remain invocation-private and cannot modify the SIP datagram. This is stateless and does not implement transaction matching or relay.
