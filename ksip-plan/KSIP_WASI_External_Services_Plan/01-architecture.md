# 01 — Hybrid architecture

## 1. Goal: two legitimate I/O paths

The old module ecosystem included SQL, Redis, HTTP, LDAP and broker connectors partly because the scripting language lacked ordinary library access. KSIP removes that restriction, without giving untrusted routing code ambient OS access. Offer standard WASI HTTP and TCP/UDP networking to compatible libraries and optional native managed pools where they help. Native Rust still owns SIP protocol state, resource admission and effects.

```mermaid
flowchart TD
   G["Routing WASM component<br/>Native-language business logic and compatible libraries"]
   G --> A["Standard WASI imports<br/>HTTP, sockets, DNS, I/O"]
   G --> B["Versioned KSIP WIT capabilities<br/>Optional managed services"]
   G --> C["SIP WIT contract<br/>Transactions, branches, registrar, defer"]
   subgraph H["Rust host"]
      A --> P["Per-app network policy and quotas"]
      B --> P2["Service access / operation policies"]
      P2 --> M["Native pools, secrets, typed providers"]
      C --> TX["SIP transaction owner and scheduler"]
      P --> IO["Async runtime / network I/O"]
      M --> IO
      TX --> Q["Bounded guest execution / continuation events"]
      P --> E["Metrics / redacted OTel"]
      M --> E
      TX --> E
   end
   IO --> HTTP[REST APIs]
   IO --> DB[PostgreSQL / other DB]
   IO --> REDIS[Redis]
   IO --> CUSTOM[Custom TCP/UDP service]
   TX <-->|SIP| PBX[Asterisk / SIP peers]
   TX -. native HEP capture .-> HOMER[HOMER]
```

Direct networking means the guest selects endpoints within policy and runs the application protocol using library code; actual syscalls are mediated by the host runtime. It is not equivalent to native OS sockets or permission to bind arbitrary local listeners. Managed services use typed resource handles/named service references and reuse native client pools. Both use the same admission, deadlines and egress policy at the appropriate layer.

| Path | Best use | Trade-offs |
|---|---|---|
| Standard WASI HTTP | Ordinary REST/HTTP clients if language toolchain maps correctly. | Host mediates requests; versions/features and connection pooling depend on runtime. |
| Direct TCP sockets | Compatible PostgreSQL/Redis/MySQL, gRPC, WebSocket, custom binary clients. | Guest protocol/TLS code, guest-readable credentials, Store-bound connections, opaque effect semantics. |
| Direct UDP | Specific approved datagram protocol. | Extra egress/resource/fragmentation checks; disabled initially. |
| Managed HTTP/SQL/Redis | Common hot-path operations, shared pools, credentials, typed result/cancellation. | Requires host adapter; optional, not sole path. |
| External proxy/service | Incompatible DB driver, privileged/specialized protocol, PgBouncer-like pooling/HTTP bridge, broker. | Additional infrastructure; existing service chosen independently. |

A general third-party client may not support WASI sockets, TLS, threading, DNS, AOT, async imports, or the Component Model. A capability available in Wasmtime is not a guarantee of a language library's portability. Developers may choose a compatible package or standardized interface; no language SDK additions in this plan.

## 2. Replacements for earlier module catalog

| Kamailio module family | Direct option | Optional managed native approach |
|---|---|---|
| http_client, http_async_client | WASI HTTP or compatible client over TCP/TLS | Shared HTTP client, per-service timeout and auth policy |
| db_postgres, db_mysql, db_sqlite, db_oracle, db_unixodbc, sqlops | Compatible network DB client; filesystem DB only under explicit separate policy | PostgreSQL first; other providers demand-driven; parameterized SQL |
| ndb_redis, db_redis, memcached | Compatible TCP client | Redis pool / cache operations, namespaced state |
| ndb_mongodb, db_mongodb, ndb_cassandra, db_cassandra | Compatible protocol clients | Optional external/managed service if justified |
| rabbitmq, kafka, nats, mqtt, evapi | Compatible clients over authorized connection | Managed publish/outbox/bounded subscriptions when needed |
| ldap, http-based billing, auth_radius | Compatible network client, UDP only if permitted | Dedicated identity/billing adapter protects credentials |
| enum, ipops | Standard hostname resolution; SIP-specific DNS via host resolver | Host SIP DNS/NAPTR/SRV policy, not emulate all DNS through WASI |
| htable | Guest local map only for invocation data | Process/shared KV (existing scope/lifetime) |
| tm, tmx, async, tsilo | Not replaced by network clients | Native transaction, async runtime integration, deferred events |
| exec | No arbitrary process execution | Explicit separately approved job API if needed |

The managed native service list consolidates responsibilities; it does not require implementing every connector. Net permission doesn't enable arbitrary OS/filesystem or SIP sends via host's core sockets; route actual SIP messages via native SIP WIT interface. Deny direct access to SIP signaling peers/ports by default unless explicitly authorized for a distinct business purpose, not a way to bypass transaction ownership.

## 3. Crate layout (adapt existing code)

```text
crates/
  ksip-wasm/
    runtime.rs
    wasi.rs            # standard import registration and scoped Store state
    execution.rs       # async invocation, cancel, deadlines
  ksip-host-api/
    context.rs
    services.rs        # WIT imports (only required managed ones)
    errors.rs
  ksip-network/
    policy.rs          # destination, operation, permission checks
    resolver.rs
    quotas.rs
    http.rs            # policy-wrapped WASI HTTP
    sockets.rs         # runtime hooks or controlled implementation
  ksip-services/
    registry.rs        # immutable pool generations
    http.rs
    postgres.rs
    redis.rs
    operations.rs      # bounded job results and effect classifications
  ksip-transaction/    # native owners, stages, completion event
  ksip-deferred/       # existing continuation manager
  ksip-config/
  ksip-observability/
  ksip-cluster/        # owner routing if already needed
wit/
  # existing contract + managed capability packages
tests/
  fixtures/            # minimal ABI components, no SDKs
  external-io/
deploy/lab/            # compose override and synthetic services
```

Use Rust async runtime adapters (Tokio candidate; reuse existing). Avoid dependency cycles: transport/protocol owners publish scoped events, guest invocation receives snapshot + handles, network cannot mutate SIP FSM directly, service host APIs return typed results or job IDs, final effects committed in owner. Shared service registry doesn't reference guest Store. Security and quotas are host control plane; untrusted guest input never chooses tenant or policy. Reuse existing SIP parser, registrar, transaction and observability implementation rather than rewrite.

## 4. Design choices and non-goals

Start with WASI HTTP and constrained outbound TCP + managed HTTP/PostgreSQL/Redis. UDP, external brokers/subscriptions, cloud SDKs and additional DB adapters optional and proven needed. No persistent arbitrary guest network server/daemon in first version; background application work requires dedicated bounded host job/event model. No raw packet capture, process spawning, host Docker socket or broad filesystem mounts. Do not conflate node HA with live guest/connection transfer. Keep compile-time libraries internal, no Kamailio module loader.

Treat direct networking as capability security and resource management, not business transaction semantics. Native pool services offer additional safe operations and better observability, not a compulsory gate for all library code.
