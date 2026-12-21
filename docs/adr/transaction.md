# Single-upstream UDP transaction spike

Status: initial phase-three lab slice. Not a complete RFC 3261/6026 proxy.

The native engine is a bounded, synchronous state machine. It takes parsed
messages, exact trusted ingress and upstream socket addresses, monotonic
milliseconds and revision-checked guest decisions; it returns sends and route
work without holding a lock across the guest. Only an initial numeric user at
the configured local domain can be routed, and a relay is accepted only for
the same user at the configured target domain and fixed upstream socket.
Transactions match magic-cookie branch, sent-by, method, CSeq, Call-ID and
From tag. Unmatched responses do not cause sends. The lab makes no claim of
public-Internet security or production readiness.

The slice caches server replies, suppresses duplicate logical dispatches,
retransmits UDP requests, defers downstream CANCEL until a provisional response,
returns local CANCEL responses, generates non-2xx downstream ACKs, and handles
the configured single dialog path including 2xx ACK and BYE. Native local 100
is not replaced by downstream 100. Guest completions have bounded deadlines and
revisions. Header parsing and forwarding are supplied by the SIP crate.

Known limitations: one downstream branch only; no forking, branch aggregation,
transport failover, TCP/TLS, full dialog/route-set grammar, persisted transactions,
or arbitrary topology. After a non-100 provisional response Timer C is reset to 181 seconds; its expiry sends CANCEL and allows 32 seconds for a final response. A matched late 2xx is forwarded after a local timeout while the transaction remains retained. CANCEL retransmission and 408
recovery are lab behavior, not full RFC state-machine coverage. Dialogs have an
hourly bound for this lab, not a production dialog lifecycle. A fixed branch
prefix is randomized per engine, but this is not a full operational identity or
security design. The accepted state uses a 32-second retention bound; exhaustive
RFC 6026 behavior remains unverified. These are follow-up work, not accepted
phase-three interoperability evidence.
