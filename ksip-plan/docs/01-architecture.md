# 01 — Native SIP kernel and overall architecture

## 1. Goals and scope

The system is a programmable stateful SIP proxy and registrar. It is not initially a B2BUA, media server, PBX or full SBC replacement. Asterisk remains a separate PBX/B2BUA, RTPengine remains a media relay. SIP is signaling; RTP packets do not transit the guest. The goal is native-language routing with a stable application ABI and independent lifecycle. Reject unsupported extensions explicitly. Design for compatibility, not a literal C-to-Rust translation.

![System overview](../diagrams/01-system.svg)

### Architectural alternatives

| Approach | Trade-off |
|---|---|
| C Kamailio + WASM module | Fastest path to protocol maturity, retains legacy internal model; useful as a prototype only |
| Incremental C/Rust replacement | Retains behavior but mixed memory ownership, process model and FFI increase complexity |
| Independent Rust engine | Cleanest boundaries; substantial protocol and interoperability work; chosen target |

A literal port of GPL Kamailio code may carry GPL obligations. Choose a license after reviewing dependencies and obtaining appropriate legal advice; use Kamailio as a behavior oracle rather than silently copying its implementation. Do not promise parity at first release.

## 2. Boundary rules

**Native host = mechanism; guest = policy.** Native services enforce SIP correctness and own long-lived resources. Guests decide what to do using validated capabilities. The native engine has no business-specific routing language or dynamic native module registration. Native crate composition at build time is not the old `.so` module system. Components may bundle compatible algorithm libraries, parsers for application payloads, cryptography, and policy. They cannot replace kernel protocol state or directly access OS privileges. External infrastructure remains external; a portable database client inside WASM is not automatically entitled to open sockets or hold durable pools.

| Native subsystem | Responsibility | Guest responsibility |
|---|---|---|
| Transport | UDP, TCP framing, TLS, WS/WSS, socket identity, backpressure | Trust/admission policy within native limits |
| SIP parser/serializer | Preserve header order, repeated fields, compact forms, bytes, body length, URI validation | Read/modify allowed fields via structured API |
| Transaction engine | UAS/UAC state machines, matching, retransmit, branch lifecycle, final response selection | Route/branch selection and permitted decisions |
| Dialog service | Route sets, tags, remote targets, direction and lifecycle | Gateway affinity, custom dialog state |
| Registrar | AoR/contact binding, expiry, ordering, flow ownership, atomic writes | Authorization, policy, expiry bounds |
| Resolver | NAPTR/SRV/A/AAAA, TTL, transport and failure semantics | Select service or next hop |
| State/timers | Scope, expiry, versioning, ownership, persistence | Business state, continuations |
| Service broker | Named SQL/Redis/HTTP/crypto/media clients, quotas | Business operations and payloads |
| Runtime | Wasmtime, generated host bindings, pooling, budgets | Guest event handlers |
| Lifecycle | Immutable generations, canary selection, drain, rollback | Initialization and schema compatibility |
| Operations | Config, metrics, traces, audit, admin API | Bounded structured diagnostic events |

## 3. Proposed workspace

```text
ksip/
  Cargo.toml / Cargo.lock
  crates/
    sip-types/           # no socket or runtime dependency
    sip-parser/          # bounded parser, loss-aware serialization
    sip-transport/       # UDP/TCP/TLS/WS listeners and outbound flows
    sip-transaction/     # explicit state machines and timer events
    sip-dialog/          # route sets and dialog identity
    sip-registrar/       # contact repository + storage traits
    sip-dns/             # resolver trait and implementation
    sip-core/            # event orchestration, authorization and commit
    state-engine/        # scoped state, CAS, expiry, persistence
    service-broker/      # bounded async clients and operations
    wasm-host/           # generated WIT bindings, scoped resource table
    wasm-runtime/        # Wasmtime compile, instantiate, budgets
    lifecycle/           # artifact verification and generation manager
    config-engine/       # serde TOML, validation, service graph
    observability/       # tracing, metrics and audit
    management/          # protected management API
    ksip-server/         # native binary composition root
    ksip-cli/            # developer + deployment CLI
  wit/                   # versioned host contracts
  sdk/{rust,go,c,csharp}/
  examples/{router-rust,router-go}/
  tests/{fixtures,sipp,interop,faults,benchmarks,lab}/
```

Direction of dependency: types -> protocol/services -> core orchestration -> server. WASM bindings convert between WIT DTOs and internal types; do not let Wasmtime types leak into SIP protocol crates. Protocol core is testable with fake clock, network sender and routing engine. Use traits at infrastructure boundaries; avoid a trait for every internal struct. Keep dependency cycles impossible. Start with fewer crates if necessary; split along these boundaries when useful.

## 4. Protocol mechanics

### Ingress

Transport validates framing and limits (UDP datagram size, TCP Content-Length, header count, URI length, body limit, per-flow buffering). Parse once. Reject malformed requests according to RFC rules; avoid reflecting traffic on invalid UDP sources. Preserve unknown headers and binary body. Detect Max-Forwards exhaustion, loops and routing errors. Top Via branch, sent-by, method and RFC transaction matching semantics—not just Call-ID—identify transaction. Perform retransmission lookup before guest invocation. Keep authentication and relay authorization enforced at commit even if policy guest fails.

### Stateful forwarding

![Request lifecycle](../diagrams/03-request.svg)

For a new transaction, allocate native server transaction where appropriate; for INVITE the host may send a local provisional 100 Trying as required by the transaction state. Guest chooses a target or reply. Host validates policy capabilities and destination, decrements Max-Forwards where required, constructs Via branch and Record-Route if requested/required by policy, creates client transactions and sends. Distinguish request URI from next-hop URI and preserve loose-route semantics. Associate responses with client branch. Maintain independent state for forked branches and correct provisional and final response behavior. ACK to non-2xx final responses is transaction-layer behavior; ACK to 2xx is a separate end-to-end request. Handle CANCEL matching, 200/481 to CANCEL as applicable, downstream CANCEL and eventual 487 to the INVITE when appropriate. Do not send error responses to ACK. Follow RFC 3261 as updated by RFC 6026 and relevant extensions. Implement timer tables against transport reliability and state, with deterministic clock tests.

### Dialogs and registrar

Dialog key includes Call-ID and local/remote tags, not Call-ID alone. Early dialogs may branch; multiple 2xx responses can create multiple dialogs. Proxy observes dialogs; it must not behave as a B2BUA or generate BYE as if it were an endpoint unless a separately designed role allows it. Route sets, target refreshes and connection flow tokens must work independently of guest globals. Registrar handles Contact q-values, expires, wildcard removal, Call-ID/CSeq ordering, multiple contacts, NAT and Path/outbound support when implemented. Never fabricate a successful registration response before durable/required contact changes are committed.

### Transport and concurrency

Use Tokio with bounded ingress queues and scheduler. Separate CPU-heavy guest execution from transport responsiveness; benchmark bounded worker pool vs async execution. Per-transaction serialization via actor/mailbox or revision-based scheduler; allow independent transactions concurrently. Shard state by transaction key. Never hold locks across untrusted guest or I/O. Prioritize protocol timers/CANCEL/ACK over ordinary guest work under overload. Reject new work safely rather than losing active transactions. Use graceful shutdown: stop accepting new initial requests, drain timers and in-flight work within deadline, report remaining state. Node crashes are different from routing updates; no claim of seamless survival across native host crashes.

## 5. Replacement of dynamic modules

See migration chapter for mapping. The initial service registry is compile-time typed Rust services, with named resource instances selected by configuration and restricted by deployment policy. Optional capabilities may be Cargo features or compile-time crate selections, not arbitrary `.so` plugins. WASM guest libraries may be linked or component-composed during build, but a deployment is a single validated component artifact. Add host capabilities only when multiple use cases justify them; avoid cloning every Kamailio API. Use standardized WASI interfaces selectively when they fit policy and tooling.

## 6. Proposed technology stack

Rust stable toolchain pinned per repository, Tokio, Wasmtime with Cranelift, Component Model/WIT and generated bindings, Serde + TOML, JSON Schema, Rustls, Hickory DNS, Reqwest/Hyper, SQL drivers with pooled connections, Redis client, tracing/OpenTelemetry/Prometheus, ArcSwap or equivalent atomic generation reference, SIPp + Asterisk + Docker Compose. Evaluate existing SIP parser crates against conformance and licensing before committing; do not assume any crate implements transaction semantics. Pin tested versions rather than specifying guessed current releases. Linux x86-64 first, ARM64 after CI and benchmarks; other platforms later.
