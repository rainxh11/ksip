# 09 — Migration from Kamailio and production ASBC feature map

The previous discussion involved a complex ASBC deployment, with dispatcher, JWT authentication, upstream registration confirmation, push parking, NAT/media, topology hiding, event subscriptions and distributed state. The mapping below is a **design scope**, not an exhaustive re-translation of original configs or a claim of compatibility. Production config files and credentials are deliberately excluded from this archive. During implementation, separately inventory each actual route, preprocessor branch, module parameter, callback, state variable and external contract using sanitized fixtures and owner review.

| Legacy functionality | Native host | Guest routing policy |
|---|---|---|
| `tm`, `tmx`, `sl` | transaction state, reply/relay, timers, suspension | route decisions, retry decisions |
| `rr`, `dialog` | Record-Route, route sets, dialog metadata | affinity, lifecycle decisions |
| `registrar`, `usrloc` | contact repository, TTL, CSeq, flow, staged writes | registration authorization and save policy |
| `dispatcher` | health probes, counters, branch events | selection algorithm, group/failover policy |
| `auth`, `auth_db`, `jwt` | protected crypto, nonce primitives, named SQL/HTTP | identity, authorization, JWT/digest/cache rules |
| `sqlops`, `ndb_redis`, `htable` | pools, typed bounded state, namespaces, CAS | queries/keys and policy within capabilities |
| `nathelper`, `websocket`, `tls` | flow metadata, transport, keepalive | contact rewriting and routing policy |
| `rtpengine` | control client and lifecycle handles | offer/answer/delete policy |
| `http_client`, `xhttp` | bounded async clients, optional HTTP listener | external service logic / request handler |
| `topos`, `topoh` | safe topology primitives/state | which routes require hiding |
| `dmq` | replication, ownership, fencing | distributed application policy |
| `pike` | rate limiter and quotas | trust, exceptions within native caps |
| `siptrace`, `acc` | trace/accounting events and exporters | selective tracing/processing |
| `textops`, pseudo-variables | structured messages, state scopes | normal code, portable libraries |
| `app_lua`, KEMI, cfg language | removed | real native-language compiled component |

## Feature-specific migration contracts

**Registration:** parse contact and auth correctly, use candidate registration until upstream response validates it if policy demands. Handle timeout, failure, deregistration, concurrent updates, push metadata, flow affinity and expiration. Document consistency between local and upstream stores. Never acknowledge success on stale candidate.

**Authentication:** separate trusted-core ingress from public clients; host enforces minimum trust policy and relay authorization. Guest JWT/digest policy uses named auth service, verification, bounded cache and expiry. SQL fallback behavior must be explicitly reviewed (avoid fail-open). Do not embed secrets in WASM; use protected key handles and native pool. Rotation should invalidate old keys safely.

**Dispatcher:** model group data in TOML, native health state independent of guest reload, guest selects algorithm and branch failover. Separate request URI from next hop and selected outgoing listener/socket. OPTIONS probes have explicit source/From and timeout. Failure decisions consider SIP response class, transaction progress, early media and whether a new logical branch is safe. Route feature events and presence separately from voice where required.

**Mobile push:** native transaction suspended with bounded timer; guest constructs push payload and correlation, host sends named HTTP operation. On re-registration, match pending call/contact and authorized device. Handle cancel before wake, timeout, sibling fork/cancel, repeated wake, stale token and session cleanup. Preserve state across guest swaps; no long-lived WASM stack. Evaluate RFC 8599 and actual push provider semantics separately.

**Media/NAT/topology:** native transport knows connection and observed source; guest chooses rewriting and media flags; host validates SIP/SDP mutation. RTPengine external, correlation and cleanup native; ensure failed/parallel branches have correct session handling. Topology hiding must preserve route sets, retransmissions, dialog tags and valid messages; encryption/key rotation and persisted token validation separate design.

**Subscriptions and transfer:** preserve Event/Subscription-State, NOTIFY transactions, routing and authentication for presence/BLF/feature-specific subscriptions; implement relevant SIP extensions rather than assume generic forwarding handles all. Transfer/re-INVITE affinity should be explicit scoped dialog state.

**Cluster/accounting:** do not assume host state shared across nodes; use registration ownership/leases, flow pinning and consistency model. Accounting is durable event with operation ID, not repeated on guest retry. Trace policy redacts credentials and push tokens. Operational management replaces native JSON-RPC/legacy runtime config with protected versioned API.

## Migration sequence

1. Freeze reference version and sanitize configs, dispatcher addresses, SQL and HTTP contracts. Inventory route graph, flags, listener zones, state scopes, timer values and external effects. Record missing definitions and deliberate legacy quirks; never silently repair them.
2. Build reference SIPp/Asterisk scenarios and sanitized semantic trace fixtures. Establish expected behavior with deployment owner, especially failure and security policies.
3. Implement native primitive gaps; port actual business decisions into normal Go or Rust functions with tests. Do not generate a fluent DSL or reproduce native cfg line by line.
4. Differential comparison on private lab, then pure shadow decisions without network effects. Review differences, measure load, run failover and security tests.
5. Stage isolated canary for approved traffic, preserve rollback and state compatibility. Do not retire original Kamailio until migration gates, operations and security review pass. Native engine deployment/rollback separate from guest binary upgrades.
