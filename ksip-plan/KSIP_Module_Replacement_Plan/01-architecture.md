# 01 — Architecture and ownership

## 1. Design principles

Kamailio exposes a great deal of infrastructure through script modules. KSIP separates the infrastructure from programmable policy. Preserve the meaningful SIP semantics while removing modules that merely compensate for limitations of a configuration DSL.

The host is a single executable (plus optional administration and service infrastructure) built from internal Rust crates. Crates are build-time organization, **not** native plugins loaded at runtime. Guest components are independently deployable, sandboxed WASM binaries. No language-specific SDK development is part of this plan.

## 2. Logical architecture

```mermaid
flowchart TD
    G["Routing WASM component(s)<br/>Pure business logic / policies"]
    W["Sandboxed WASM runtime<br/>Wasmtime, limits, generations"]
    API["Versioned WIT host capabilities<br/>Typed resources, events and outcomes"]
    subgraph H["Native Rust SIP engine"]
       IN["Ingress, parser, transport, TLS, security"]
       TX["Transactions, branch state, timers, UAC"]
       DG["Dialog, registrar, deferred transactions"]
       DP["Destination pools and health probing"]
       IO["Bounded I/O, storage and event adapters"]
       CTRL["Config snapshots, admin, metrics and tracing"]
    end
    G <--> W
    W <--> API
    API <--> TX
    API <--> DG
    API <--> DP
    API <--> IO
    IN --> TX
    TX <--> DG
    CTRL --> W
    CTRL --> IN
    CTRL --> DG
    IO <--> DB["PostgreSQL / Redis"]
    IO <--> E["HTTP / messaging / billing"]
    IO <--> M["RTPEngine control"]
    IN <--> SIP["SIP clients / Asterisk / carriers"]
```

## 3. Suggested internal crates

Names are logical proposals; merge or split to match existing code. Avoid circular dependencies and duplicated models.

| Crate | Responsibility |
|---|---|
| ksip-server | Compose services, start listeners, supervise shutdown. |
| ksip-sip | Parser, serializer, typed SIP message/URI/header model. |
| ksip-transport | UDP, TCP, TLS, WS/WSS, optional SCTP; connection registry, DNS resolution and sends. |
| ksip-transaction | RFC transaction state machines, response aggregation, retransmissions, branch lifecycle. |
| ksip-dialog | Dialog registry, route context, expiry, events, optional SIP session timers. |
| ksip-registrar | Validated registration lifecycle, contact repository, expiry, Path, flow association. |
| ksip-deferred | Transaction retention, triggers, continuation scheduler, cancellation, deduplication. |
| ksip-uac | Host-initiated requests, probes, digest challenges, outbound subscriptions. |
| ksip-subscription | SIP subscription and publication lifetimes, refresh, expiry, NOTIFY. |
| ksip-destinations / ksip-routing | Backend pools, health snapshots and route primitives; policy stays in guest. |
| ksip-resolver | SIP DNS resolution, cache, DNSSEC when required. |
| ksip-sdp / ksip-media / ksip-rtpengine | SDP types, media control, relay client and cleanup. |
| ksip-security / ksip-auth / ksip-topology | Ingress validation/ACLs, digest, secret-backed crypto, topology preservation. |
| ksip-storage | KV, contact persistence, database connection pools; bounded access. |
| ksip-events / ksip-scheduler / ksip-cluster | Native events, deadlines, cluster-owned delivery. |
| ksip-wasm / ksip-host-api | Compile/validate/instantiate components, WIT bindings, authorization, effect journal, error mapping. |
| ksip-config / ksip-admin / ksip-observability | Snapshots, management, telemetry, rollout and diagnostics. |

Suggested repo layout:

```text
crates/             # internal crates above
wit/                # only language-neutral contract and versions
config/             # declarative examples/schema
tests/
  fixtures/         # minimal WASM ABI fixtures; not an SDK
  sipp/
  asterisk/
  rtpengine/
  reference-kamailio/
  hot-reload/
  fault-injection/
  interoperability/
deploy/
  lab/              # Docker Compose lab, fixtures, runner scripts
docs/
```

Do not add language-specific SDK directories.

## 4. Request lifecycle

```mermaid
flowchart TD
  A[Receive packet or stream frame] --> B[Bounded parse and ingress security]
  B --> C{Existing transaction or correlated protocol message?}
  C -->|Yes| D[Native matching and protocol handling]
  C -->|No| E[Allocate context and pin routing generation]
  D --> F{Policy callback required?}
  F -->|Yes| E
  F -->|No| Z[Native action / timers]
  E --> G[Invoke WASM with scoped resources and budget]
  G --> H{Valid outcome?}
  H -->|No| I[Discard staged changes, compatible fallback or native recovery]
  H -->|Yes| J[Validate and commit decisions]
  I --> J
  J --> K[Forward, respond, drop, defer or schedule permitted effect]
  K --> Z
  Z --> M[Lifecycle, metrics, audit and cleanup]
```

- Ingress enforces framing, header/URI/body limits, source limits, transport permissions before guest execution.
- Native matching distinguishes retransmissions, ACK for non-2xx INVITE final responses, CANCEL correlation, branch replies, and ACK for 2xx as appropriate to SIP proxy behavior.
- Match new events to active or pinned generation. A new standalone request uses the active generation; correlated event uses the owning transaction's generation.
- Guest receives read-only message view and controlled mutable edits, not raw socket or native pointers.
- Make decisions and validate their legality before committing send/reply/store/authorize effects.
- Host handles native timers and signaling state after the guest invocation ends. Policy callbacks are bounded; no guest worker is assumed alive for the lifetime of a call.
- Protocol handling remains correct even if a callback traps, e.g. a matched CANCEL cannot be ignored simply because guest code is unavailable.

## 5. State and concurrency

Use asynchronous Rust execution (Tokio is a reasonable candidate), sharded maps or transaction actors and bounded queues. Keep state ownership explicit. Route all events for a transaction through one serialization boundary, or an equivalent proven atomic transition mechanism. Never await an external service while holding a transaction or AoR lock. Use monotonic deadlines, typed IDs, generation numbers, and deterministic cleanup.

Read operations may return snapshots. Any decision based on a snapshot must revalidate its relevant version and state at commit. Prefer small guest inputs and incremental host queries; measure boundary overhead rather than assuming zero-cost calls.

## 6. Proxy, registrar, and SBC distinction

Start with a stateful SIP proxy and registrar, then add SBC policy and media relay adapters. Do not silently turn a proxy into a B2BUA. True two-leg call control, independent dialog creation, call parking on established dialogs, media bridging, transcoding, recording and music-on-hold may require Asterisk/FreeSWITCH or a later explicit B2BUA scope.

## 7. Threat boundary

WASM is a sandbox, not an unlimited trusted runtime. Grant per-component capabilities and resource quotas; restrict network, file and secret access. Expose only authorized, opaque host resources. Keep admin/control plane separate from signaling listeners. The native runtime may itself have vulnerabilities: fuzz parsers, validate bounds, pin reviewed dependencies, and use deployment-level isolation.

## 8. Non-goals

No custom SIP scripting language, AST builder, pseudo-variable DSL, native plugin loader, automatic translation of existing configs, language-specific SDK projects, RTP packet processing in WASM, full IMS for the initial release, or automatic failover of live TCP/TLS/WS sockets.
