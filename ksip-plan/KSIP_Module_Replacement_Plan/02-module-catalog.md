# 02 — Kamailio module replacement catalog

This is a broad catalog of common general-purpose modules, related families, and selected specialist modules in Kamailio 6.1. It is grouped by responsibility, not popularity statistics or a claim that every module is required. Definitions summarize the documented functionality; KSIP replacements are proposals. Consult the upstream manuals before claiming feature parity. Grouped module names share a proposed replacement, not necessarily identical behavior.

**Location:** CORE = native Rust host; WASM = guest code/library; HYBRID = host primitives plus guest policy; EXTERNAL = service adapter; REMOVE = module abstraction unnecessary. **Priority:** P0 proxy foundation, P1 SBC, P2 registration, P3 deferred/I/O, P4 distributed/general integrations, P5 specialist/optional. Priorities describe initial implementation sequencing, not importance to all deployments. An earlier milestone may need a subset of an otherwise later capability.

## A. SIP protocol, transactions, and dialogs

| Kamailio module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| tm | Transaction manager | Stateful requests, retransmissions, timers, branching, replies, CANCEL and failures. | Native transaction state machines with opaque transaction and branch resources. | CORE | P0 |
| tmx | Transaction extensions | Inspects, suspends and resumes transactions, extends routing callbacks. | Typed lifecycle and continuation API. | CORE | P3 (inspection P0) |
| sl | Stateless replies | Sends replies without retaining a transaction. | Native stateless response path; select stateful reply when required. | CORE | P0 |
| rr | Record-Route / Route | Inserts and processes route information to retain signaling path. | Typed route-set, loose/strict routing behavior and Record-Route primitives. | CORE | P0 |
| maxfwd | Hop limit processor | Handles Max-Forwards and loop prevention related checks. | Ingress/forward pipeline with correct local responses and one decrement per forward. | CORE | P0 |
| sanity | Message validation | Checks malformed or inconsistent SIP data. | Bounded parser and protocol validators. | CORE | P0 |
| dialog | Dialog tracking | Tracks dialog state, call durations, associated attributes and termination. | Native dialog registry and lifecycle events. | CORE | P1 |
| dlgs | Lightweight dialog statistics | Tracks call-related signaling state with less scope than dialog. | Lightweight tracking mode in dialog registry. | CORE | P1 |
| tsilo | Transaction silo | Indexes pending transactions by identity; adds branches when contacts appear. | DeferredTransactionManager plus registrar events, late branch policy. | HYBRID | P3 |
| async | Async route execution | Suspends and resumes processing after a delay or async operation. | Host async I/O, explicit continuation event. | CORE | P3 |
| sst | SIP session timers | Tracks refresh/expiration behavior from negotiated session timers. | Native session timer tracking appropriate to proxy role; policy chooses use. | HYBRID | P1 |
| uac | Outbound user agent | Generates requests, outbound authentication, identity rewriting. | Native UAC, challenge processing and policy-driven header transformations. | HYBRID | P1 |
| uac_redirect | Redirect handling | Extracts and follows selected destinations from 3xx responses. | Typed redirect policy with authorized target validation and branch creation. | HYBRID | P1 |
| siputils | SIP utilities | Checks URI, method, dialog fields, message attributes. | Typed SIP data model and pure helpers. | HYBRID | P0 |
| corex, kex | Core extensions | Expose additional internal functionality to script. | Explicit capability APIs for meaningful operations only. | REMOVE | P0 |
| call_obj | Call ID allocator | Allocates numeric IDs from a pool. | Native resource IDs or guest-generated non-security identifiers. | HYBRID | P1 |

## B. Registration, location, NAT, transports

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| registrar | SIP registrar | Validates and applies REGISTER bindings; resolves contacts. | Native REGISTER processing and lookup API. | CORE | P2 |
| usrloc | Location repository | Keeps contact bindings, expiry, paths, connection and registration metadata. | Native concurrent, pluggable-at-build-time contact repository. | CORE | P2 |
| p_usrloc | Distributed location | Partitions location records over databases. | Sharded Redis/SQL repository, versioned updates and owner metadata. | HYBRID | P4 |
| nathelper | Signaling NAT helpers | Detects signaling NAT, repairs contact/routing, supports keepalives. | Native NAT-aware flow/contact representation and configurable policies. | HYBRID | P2 |
| nat_traversal | Alternative NAT handling | Tracks NATed endpoints and connectivity. | Flow and keepalive manager, without a separate module. | CORE | P2 |
| path | SIP Path | Retains intermediary proxy routes during registration. | Path parsing/building and stored registration path. | CORE | P2 |
| outbound | SIP Outbound | Maintains outbound signaling flows and identifiers. | Connection-scoped flow tokens, flow lookup and recovery semantics. | CORE | P2 |
| keepalive | Peer monitoring | Schedules SIP probes and records availability. | Host probe scheduler using native UAC. | CORE | P1 |
| stun | STUN support | Supports relevant connectivity/keepalive needs. | Native STUN where needed for signaling; external STUN/TURN for media. | HYBRID | P2 |
| websocket | SIP over WebSocket | Carries SIP signaling over WS/WSS. | Native WS/WSS transport with origin and limits policy. | CORE | P2 |
| tcpops | Connection controls | Inspects and tunes TCP connections. | Typed connection metadata and constrained transport controls. | CORE | P0 |
| tls, tlsa, tls_wolfssl | TLS variants | Secure SIP transport and certificate handling. | Native TLS implementation (rustls candidate, verify required features). | CORE | P0 |
| sctp | SCTP transport | SIP over SCTP. | Optional native transport after interoperability design. | CORE | P5 |
| dnssec | Validated DNS resolution | Validates DNS used for SIP routing. | Host DNSSEC-capable resolver with policy. | CORE | P1 |

## C. Routing, destination selection, translation

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| dispatcher | SIP load balancer | Probes gateways; weighted, round-robin, hash and load-informed selection; failover. | Shared destination health/load snapshots, guest selection policy, native branch retry controls. | HYBRID | P1 |
| dialplan | Translation engine | Rewrites telephone numbers/identifiers from matching rules. | Pure guest functions and immutable typed rule data. | WASM | P1 |
| drouting | Dynamic routing | Chooses gateways via prefix/group/rule. | Guest prefix index, ranked candidate list and host branch primitives. | WASM | P1 |
| lcr | Least-cost routing | Selects carriers by cost/preferences. | Typed price data, guest ranking, budget/credit checks. | WASM | P1 |
| carrierroute | Carrier routing | Routes by prefix, carrier, domain and policy. | Guest routing tables and destination registry. | WASM | P1 |
| pdt | Prefix-to-domain | Maps prefixes to domains. | Pure trie/dictionary lookup. | WASM | P1 |
| mtree | Prefix cache | Fast hierarchical/prefix matching. | Guest trie or native shared immutable large dataset index. | HYBRID | P1 |
| pdb | Number portability | Resolves ported-number routing data. | External portability lookup with bounded cache. | HYBRID | P4 |
| enum | ENUM lookup | Resolves E.164 to service/destination via DNS. | Host DNS operations with guest ENUM policy. | HYBRID | P1 |
| domain | Local domain registry | Identifies server's own domains. | Typed host config/tenant directory. | HYBRID | P1 |
| domainpolicy | Federation policies | Applies domain-specific connection rules. | Guest federation authorization policy. | WASM | P1 |
| alias_db | Identity alias lookup | Resolves alternative to canonical identities. | Data repository lookup through authorized host storage. | WASM | P2 |
| speeddial | Short dialing codes | Resolves user-specific short codes. | Guest repository function. | WASM | P2 |
| prefix_route | Prefix script selection | Dispatches to named configuration routes. | Native guest function selection, no DSL module. | REMOVE | P1 |
| rtjson | JSON routing descriptions | Parses JSON routing inputs and destination branches. | Deserialize into typed decision data; guest policy and native forwarding. | WASM | P1 |
| phonenum | Telephone normalization | Parses/checks/normalizes international numbers. | Compatible number library or typed host helper when needed. | WASM | P1 |
| geoip, geoip2 | IP geography | Resolves IP attributes/geographical data. | Shared dataset service/cache and guest policy. | HYBRID | P4 |

## D. Authentication, security, access

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| auth | SIP digest authentication | Generates challenge and verifies digest response. | Native digest, nonce lifecycle, supported algorithms, replay policy. | CORE | P2 |
| auth_db | Credential lookup | Obtains credential data from DB for verification. | Host credential provider; opaque secrets and parameterized queries. | HYBRID | P2 |
| auth_ephemeral | Short-lived auth | Verifies time-limited credentials using shared secret. | Host verifier, guest issuance/access policy. | HYBRID | P2 |
| auth_xkeys | Shared-key auth | Authenticates via configured shared-key mechanisms. | Host key vault and narrow sign/verify capabilities. | HYBRID | P2 |
| auth_radius, misc_radius | RADIUS auth/attributes | Connects to RADIUS for auth and attributes. | External RADIUS adapter. | EXTERNAL | P4 |
| permissions | ACL and trusted peers | Checks source ranges and routing permissions. | Native CIDR/peer registry; guest tenant policy. | HYBRID | P1 |
| pike | Source flood detection | Tracks excessive traffic from sources. | Ingress flood limiter before WASM. | CORE | P0 |
| ratelimit, pipelimit | Traffic shaping | Limits rates by configured policies. | Native token buckets/windows and atomic quota service. | HYBRID | P0 |
| secfilter | Signaling security filtering | Blocks traffic by configurable message fields. | Baseline host checks, additional typed guest policy. | HYBRID | P0 |
| blst | Destination blacklist API | Exposes destination denylist behavior. | Circuit breaker / host TTL denylist. | HYBRID | P1 |
| userblocklist | Per-user destination rules | Blocks user or global destinations. | Guest prefix policy with shared repository. | WASM | P1 |
| group | Identity group lookup | Checks membership in DB-backed groups. | Guest identity authorization using typed repository. | WASM | P2 |
| topoh | Topology hiding | Obscures internal signaling path information. | Native authenticated reversible tokens and validated restoration. | CORE | P1 |
| topos | Topology stripping | Removes selected internal signaling data and restores for later messages. | Native stored topology mappings with lifecycle cleanup. | CORE | P1 |
| topos_htable, topos_redis | Topology data backends | Store/restores topology-related state. | Memory/Redis-backed native topology store. | HYBRID | P1/P4 |
| crypto, gcrypt | Crypto utilities | Hash, encryption, signing and related operations. | Pure compatible libraries for non-secret operations; host-controlled secret operations. | HYBRID | P1 |
| jwt | JWT operations | Issues and validates tokens. | Compatible library or trusted auth service; constrain algorithms and key access. | HYBRID | P2 |
| secsipid, secsipid_proc, stirshaken | Caller identity | Signs/verifies telephone identity. | Dedicated identity service, typed SIP Identity header integration. | HYBRID | P5 |

## E. Media and QoS

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| rtpengine | Media relay controller | Controls SDP offer/answer, media relay, NAT, SRTP and cleanup. | Native RTPEngine control client, keep external RTPEngine relay. | HYBRID | P1 |
| rtpproxy | RTPProxy controller | Commands external RTPProxy relay. | Alternative media adapter if required. | EXTERNAL | P5 |
| mediaproxy | MediaProxy integration | Controls external relay for media connectivity. | External media adapter. | EXTERNAL | P5 |
| lrkproxy | Kernel-oriented relay integration | Controls optimized media forwarding. | Consolidate around RTPEngine or add native protocol adapter. | EXTERNAL | P5 |
| sdpops | SDP editing and inspection | Parses codecs, transport attributes and media lines. | Typed SDP model with validated edit/serialization. | HYBRID | P1 |
| qos | Negotiated media tracking | Tracks negotiation/session information. | Dialog-associated SDP metadata and relay statistics. | HYBRID | P1 |
| rtp_media_server | Media server | Provides media server functionality. | Asterisk, FreeSWITCH or dedicated media service. | EXTERNAL | P5 |
| mohqueue | Music-on-hold queue | Queues calls with music-on-hold. | PBX queue or media application; established-call parking is separate. | EXTERNAL | P5 |

## F. Language, SIP message and data utilities

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| pv | Pseudo-variable model | Exposes message and runtime properties. | Typed WIT request/response/context properties. | REMOVE | P0 |
| avp, avpops | Attribute-value pairs | Stores/manipulates associated data. | Guest local state or explicitly scoped host metadata. | REMOVE | P0 |
| textops | Text operations | Checks and modifies messages/headers. | Typed message editor and pure string helpers. | WASM | P0 |
| textopsx | Extended text editing | Adds extra message/header operations. | Typed parser/editor; bounded raw editing only if needed. | HYBRID | P0 |
| pv_headers | Header access | Collects and modifies headers. | Ordered, multi-valued typed header collection. | REMOVE | P0 |
| regex | Regular expressions | Matches text through regex. | Compatible library with resource limits. | WASM | P1 |
| math | Math utilities | Calculates numeric expressions. | Native guest arithmetic/library. | REMOVE | P0 |
| matrix | Matrix lookups | Provides indexed table operations. | Native arrays, maps, matrices. | REMOVE | P0 |
| jansson, json | JSON operations | Parses and manipulates JSON. | WASM-compatible JSON library with size limits. | WASM | P1 |
| xmlops | XML operations | Parses/queries documents. | Compatible XML library; disable unsafe expansion by default. | WASM | P5 |
| pvtpl | Template rendering | Renders templates via pseudo-variables. | Ordinary guest template library. | WASM | P1 |
| uuid | Unique IDs | Generates UUIDs. | Compatible ID library using host entropy when required. | WASM | P1 |
| ipops | IP and DNS utilities | Parses IP addresses, checks ranges, resolves names. | Typed IP data / native resolver. | HYBRID | P0 |
| uri_db | DB URI ops | Looks up URI-related identity/authorization. | Typed URI functions + host-backed identity repository. | WASM | P2 |
| cfgutils | Misc script utilities | Random, synchronization, helpers. | Standard guest library or native atomic capabilities for shared state. | REMOVE | P0 |
| diversion | Diversion signaling | Inserts redirection/diversion information. | Typed Diversion header validation/manipulation. | WASM | P1 |
| tmrec | Time recurrence | Matches recurrence rules. | Compatible calendar library; explicit timezone policy. | WASM | P1 |
| posops | Buffer offsets | Manipulates positions in message bytes. | Typed serialization rather than buffer editing. | REMOVE | P0 |
| gzcompress | Compression | Compresses/decompresses message bodies. | Compatible library, bounded output size. | WASM | P5 |

## G. Database, I/O, events

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| htable | Shared hash table | Shared key-value state, TTLs and operations. | Namespaced native KV, atomic operations, quotas, metrics. | CORE | P2 |
| db_mysql | MySQL/MariaDB driver | Database access. | Host-managed SQL pool. | HYBRID | P4 |
| db_postgres | PostgreSQL driver | Database access. | Host-managed SQL pool and parameterized queries. | HYBRID | P2 |
| db_sqlite | SQLite backend | Local database storage. | Native SQLite adapter with bounded concurrency. | HYBRID | P4 |
| db_oracle, db_unixodbc | Enterprise drivers | Connects Oracle/ODBC sources. | External service or statically linked native provider if justified. | EXTERNAL | P5 |
| db_redis, ndb_redis | Redis access | Storage and direct Redis operations. | Host Redis client/pool exposed as constrained capability. | HYBRID | P2 |
| db_mongodb, ndb_mongodb | Document DB access | MongoDB operations. | External document store adapter. | HYBRID | P4 |
| db_cassandra, ndb_cassandra | Wide-column DB | Cassandra operations. | External Cassandra adapter. | HYBRID | P5 |
| db_cluster | DB clustering | Backend selection and failover. | Connection pool resilience and managed database clustering. | HYBRID | P4 |
| db_text, db_flatstore | File-backed data | Text records and append output. | Typed snapshots, imports and bounded writers. | HYBRID | P4 |
| sqlops | Direct SQL | Runs SQL operations from routing scripts. | Named connection and parameterized capability. | HYBRID | P3 |
| memcached | Distributed cache | Cache operations. | External cache adapter. | EXTERNAL | P4 |
| ldap | Directory access | Queries directories. | Directory service adapter. | EXTERNAL | P4 |
| http_client | HTTP calls | Calls remote APIs. | Async host HTTP client or compatible gated WASI HTTP interface. | HYBRID | P3 |
| http_async_client | Async HTTP | Performs HTTP calls without blocking signaling workers. | Same async HTTP adapter, completion events and deadlines. | HYBRID | P3 |
| mqueue | Internal queue | Shares messages between workers. | Bounded host channels and event queue. | CORE | P3 |
| rabbitmq | AMQP integration | Publishes/consumes messages. | Optional broker adapter. | EXTERNAL | P4 |
| kafka | Event streaming | Publishes events to Kafka. | Durable async event producer. | EXTERNAL | P4 |
| nats | Pub/sub | Exchanges messages across services. | Optional NATS event adapter. | EXTERNAL | P4 |
| mqtt | Pub/sub | Publishes/receives MQTT messages. | External MQTT adapter. | EXTERNAL | P5 |
| evapi | External event bridge | Exchanges events with network applications. | Versioned broker, gRPC or WebSocket control-plane event API. | HYBRID | P4 |
| exec | External commands | Invokes OS processes. | Explicitly authorized job/service API; no unrestricted shell. | HYBRID | P5 |
| slack | Notifications | Sends Slack messages. | Guest business action through allowed HTTP endpoint. | WASM | P4 |

## H. Presence and supplementary services

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| presence | Presence server | Handles publication/subscription and NOTIFY. | Host subscription/publication state plus service policy. | HYBRID | P5 |
| presence_xml | XML presence | Processes documents and watcher authorization. | Presence service + compatible bounded XML handling. | HYBRID | P5 |
| presence_dialoginfo | Dialog event package | Publishes call state and BLF. | Dialog lifecycle -> subscription notifications. | HYBRID | P5 |
| presence_mwi | Message waiting | Publishes voicemail availability. | Voicemail events to typed SIP NOTIFY. | HYBRID | P5 |
| presence_reginfo | Registration events | Distributes registration status. | Native registration events + subscription lifecycle. | HYBRID | P5 |
| presence_conference | Conference events | Distributes conference state. | External conference state source + NOTIFY. | HYBRID | P5 |
| pua | Presence UAC | Generates/manages SUBSCRIBE/PUBLISH. | Native UAC and subscription timers. | HYBRID | P5 |
| pua_dialoginfo | Dialog presence publisher | Publishes changes in call state. | Dialog event consumer and publication. | HYBRID | P5 |
| pua_usrloc, pua_reginfo | Registrar publisher | Publishes changes in registration state. | Registrar event consumer. | HYBRID | P5 |
| sca | Shared call appearances | Synchronizes shared lines/devices. | Specialized service backed by dialog and subscription state. | HYBRID | P5 |
| rls | Resource List Server | Aggregates subscriptions. | Dedicated presence service. | HYBRID | P5 |
| xcap_client, xcap_server | XML config access | Accesses/stores presence-related documents. | External XCAP / provisioning service. | EXTERNAL | P5 |
| msilo | Offline SIP MESSAGE silo | Stores undelivered messages for later delivery. | Durable queue with TTL, delivery state, registrar trigger, not the INVITE transaction silo. | HYBRID | P5 |
| msrp | MSRP relay | Relays session messaging. | Dedicated MSRP service. | EXTERNAL | P5 |
| imc | Group messaging | Supports messaging conferences. | Messaging service. | EXTERNAL | P5 |
| sms, smsops | SMS gateway/encoding | Translates or manipulates SMS signaling. | SMS provider adapter and compatible encoding library. | HYBRID | P5 |
| xmpp | SIP/XMPP gateway | Bridges messaging systems. | External gateway. | EXTERNAL | P5 |

## I. Accounting, monitoring, administration

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| acc | Accounting | Emits transaction and call accounting records. | Lifecycle events, durable CDR/outbox pipeline. | HYBRID | P1 |
| acc_json | JSON accounting | Serializes accounting events. | Typed event serialization in host or policy. | WASM | P1 |
| acc_radius, acc_diameter | Accounting protocols | Sends accounting to charging systems. | RADIUS/Diameter adapters. | EXTERNAL | P5 |
| cnxcc | Credit control | Enforces credit, call duration and concurrency. | Host admission/reservations, timers and billing service; termination semantics depend on proxy/B2BUA role. | HYBRID | P5 |
| call_control | Call control adapter | Consults external admission/call control. | Typed billing/admission API. | HYBRID | P5 |
| xlog | Logging | Logs runtime/script messages. | Native structured tracing plus bounded guest logging. | CORE | P0 |
| log_systemd | Journal logging | Sends logs to system journal. | Native log sink. | CORE | P1 |
| log_custom, file_out | Custom output | Writes logging to alternate sinks. | Configured exporters / bounded file writer. | HYBRID | P1 |
| statistics, counters | Counters and stats | Exposes runtime statistics. | Native atomic metrics/OpenTelemetry. | CORE | P0 |
| statsd, influxdbc | Metric integrations | Sends metrics to monitoring systems. | Collector/exporter infrastructure. | EXTERNAL | P4 |
| xhttp_prom | Prometheus API | Publishes metrics over HTTP. | Auth/network-restricted Prometheus endpoint. | CORE | P1 |
| siptrace | SIP traces | Captures signaling for diagnostics. | Native trace middleware/HEP export. | CORE | P1 |
| sipcapture | Capture server | Collects SIP traffic centrally. | External HOMER infrastructure. | EXTERNAL | P4 |
| sipdump | Local capture | Writes SIP traffic and associated attrs. | Optional bounded capture with redaction. | CORE | P1 |
| debugger | Script debugger | Inspects configuration execution. | Guest compiler/debug symbols, WASM trap traces, host conformance harness. | HYBRID | P0 |
| benchmark, cfgt | Config testing | Measures and traces execution. | Unit tests, host ABI harness and benchmarks. | REMOVE | P0 |
| ctl | RPC control transport | Exposes administrative commands. | Authenticated Unix socket, HTTP or gRPC control plane. | CORE | P1 |
| jsonrpcs, xhttp_rpc, xmlrpc | Management RPC | Remote management operations. | Unified versioned admin API rather than multiple transports by default. | CORE | P1 |
| xhttp, microhttpd, nghttp2 | Embedded HTTP | Receives HTTP requests/control. | Separate native HTTP control plane. | CORE | P1 |
| cfg_rpc | Config changes | Updates runtime settings through management. | Validated atomic reload/candidate generation. | CORE | P0 |
| cfg_db | DB config source | Loads parameters from database. | Optional typed snapshot provider, data only. | HYBRID | P4 |
| rtimer, ptimer | Timed execution | Calls configuration routes on schedule. | Native scheduler + guest timer events. | CORE | P3 |
| evrexec | Background tasks | Runs event routes on dedicated workers. | Host async executor and bounded task service. | CORE | P3 |
| sworker | Worker allocation | Provides specialized message processing resources. | Runtime executors, bounded work queues, affinity if measured useful. | CORE | P0 |

## J. Clustering and HA

| Module | What it is | What it does | KSIP replacement | Location | Priority |
|---|---|---|---|---|---|
| dmq | Distributed message exchange | Communicates application state/events among nodes. | Cluster event bus with owner/epoch, delivery and dedupe contracts. | HYBRID | P4 |
| dmq_usrloc | Registration replication | Replicates contact location between nodes. | Shared/replicated contact repository with versioned events and identity ownership. | HYBRID | P4 |
| db_cluster | Database failover | Selects available DB backends. | Managed DB clustering and bounded resilient pool. | HYBRID | P4 |
| keepalive | Peer monitoring | Detects peer availability. | Native probe/health snapshot, optionally cluster scoped. | CORE | P1 |

## K. Specialized carrier/IMS

Out of initial SBC/proxy scope. Implement only after a specific product requirement and protocol specification review.

| Module family | What it is / does | KSIP replacement | Location |
|---|---|---|---|
| cdp, cdp_avp | Diameter transport and AVP operations | Dedicated Diameter peer/service and typed adapter. | EXTERNAL |
| ims_auth | IMS subscriber authorization/authentication | IMS-specific credential service. | HYBRID |
| ims_dialog | IMS dialog lifecycle | Native dialog service extended with IMS metadata. | HYBRID |
| ims_icscf | I-CSCF routing | Specialized routing application and subscriber data access. | WASM |
| ims_registrar_pcscf, ims_registrar_scscf | P-CSCF and S-CSCF registration | IMS-aware registrar with host protocol constraints and guest policies. | HYBRID |
| ims_usrloc_pcscf, ims_usrloc_scscf | IMS location records | Dedicated schema/repository capabilities. | HYBRID |
| ims_ipsec_pcscf | IPSec security associations | Privileged native/external security service. | EXTERNAL |
| ims_charging, ims_ocs | Charging and online credit | Service adapter and host admission/reservation timers. | EXTERNAL |
| ims_qos, ims_qos_npn | IMS policy/QoS coordination | Dedicated policy control integration. | EXTERNAL |
| ims_isc | IMS service triggering | Specialized application-server routing policy. | HYBRID |
| sipt | SIP-T/SIP-I body operations | Compatible ISUP codecs and typed MIME/body handling. | HYBRID |
| osp | Provider peering/settlement | External settlement adapter. | EXTERNAL |
| lost | Location-based routing | Standards-compatible location routing service. | EXTERNAL |

## L. Embedded language modules: remove embedding layer

| Module | Original purpose | KSIP replacement |
|---|---|---|
| app_lua, app_lua_sr | Lua embedding | Single WASM runtime and WIT contract; language tooling not in this plan. |
| app_python, app_python3, app_python3s | Python embedding | Same WASM boundary; do not implement Python SDK/runtime integration. |
| app_jsdt | JS embedding | Same WASM boundary. |
| app_ruby, app_ruby_proc | Ruby embedding | Same WASM boundary. |
| app_java | Java embedding | Same WASM boundary. |
| app_mono | Managed-code embedding | Same WASM boundary. |
| app_perl | Perl embedding | Same WASM boundary. |
| kemix | KEMI extension API | WIT capabilities, no KEMI emulation. |

Do not assume arbitrary packages/OS APIs compile for WASM. No new language SDKs are mandated by any table row.

## M. Consolidation matrix

| Host service / strategy | Key consolidated modules |
|---|---|
| SIP protocol + transaction engine | tm, tmx, sl, rr, maxfwd, sanity, corex, kex, siputils |
| Deferred manager + scheduler | tsilo, async, tmx suspend/resume, rtimer, async HTTP completion |
| Registrar + transport registry | registrar, usrloc, nathelper, nat_traversal, path, outbound, websocket, tcpops |
| Dialog + subscription lifecycle | dialog, dlgs, sst, presence, pua families |
| Destination/health + guest routing | dispatcher, keepalive, dialplan, drouting, lcr, carrierroute, pdt, mtree |
| Security and identity | auth, auth_db, permissions, pike, ratelimit, topology and crypto families |
| Media adapter and SDP | rtpengine, sdpops, rtpproxy, other relays |
| KV and external I/O | htable, db families, sqlops, HTTP, messaging and cache |
| Telemetry/control plane | xlog, acc, statistics, siptrace, ctl, xhttp_prom, cfg_rpc |
| Ordinary programming and typed data | pv, avp, textops, regex, math, JSON, templates, and similar utils |
