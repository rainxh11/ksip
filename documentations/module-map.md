[KSIP](../README.md) / [Write a policy](writing-a-policy.md) / [API](routing-api.md) / [Route comparison](kamailio-comparison.md) / **Module map**

# Map Kamailio responsibilities to KSIP

Map each Kamailio module by the behavior it provides. Put routing
decisions in the WebAssembly policy, leave SIP transaction state in
the Rust host and identify any external services the policy needs.

For example, a policy can keep a busy response from the first PBX but
try the backup once after a temporary service failure. Test those two
responses separately on the wire.

KSIP has no `loadmodule`, `modparam`, KEMI runtime or native extension
loader. These mappings describe responsibilities. They do not imply API
compatibility or identical defaults. See the
[Kamailio 6.0 module index](https://www.kamailio.org/docs/modules/6.0.x/)
for the original module interfaces.

**Reading the tables** · A linked lab describes one reproducible scenario.
A source link identifies a mechanism. A gap needs an explicit design or
test before it can be part of a migration. Separate profiles may be
mutually exclusive.

## Route execution and SIP state

| Kamailio area | What moves to KSIP | Important boundary or gap |
| --- | --- | --- |
| Native configuration, KEMI, `app_lua` | [Compiled policy](writing-a-policy.md) plus data-only TOML | Rewrite decisions in ordinary code. No script interpreter or native plugin ABI |
| `pv`, `textops`, `textopsx`, `siputils` | [WIT metadata and byte-oriented fields](routing-api.md#host-calls), ordinary string operations | No raw packet substitution. Protected fields and edit grants apply |
| `sanity`, `maxfwd` | [Parser](../crates/sip/src/lib.rs) and native message processing | Test malformed lengths, compact headers and exhausted hops at ingress |
| `sl` | Local response proposals and [native health handling](../crates/ksip/src/lib.rs) | Host validates statuses and owns serialization. ACK never gets an error reply |
| `tm`, `tmx` | [Native transactions](../crates/transaction/src/lib.rs), branch matching, timers and aggregation | Guest returns a decision. No free-form transaction callbacks in the starter |
| `rr`, `dialog` | Native route sets, tags and refresh handling | Test [mid-dialog re-INVITE](../lab/refresh/README.md) and BYE in both directions. Call-ID alone is insufficient |
| `dispatcher`, `keepalive` | [Fixed groups](../docs/adr/proxy-groups.md) or a [health and drain profile](../lab/dispatch-health/README.md) | Decide which behavior is needed. Static 503 failover and health-based admission have different triggers |
| `uac`, `uac_redirect` | Specific upstream registration and redirect flows in [native logic](../docs/adr/transaction.md) | No general guest UAC. A received Contact cannot authorize an arbitrary next hop |
| `dialplan`, `prefix_route`, `userblacklist` | Explicit match tables, allowlists and denials in the component | The fixed proxy checks the same admitted numeric user. General number rewriting requires a matching native grant |

The [two-PBX comparison](kamailio-comparison.md) shows exactly where
`t_on_failure` disappears from the application code. The policy picks a
group once. The transaction owner decides when the next branch is legal.
For reliable provisional responses, compare the [single Asterisk](../lab/prack/README.md)
and [parallel Asterisk](../lab/prack-fork/README.md) PRACK scenarios.

## Identity, registration and transport

| Kamailio area | What moves to KSIP | Important boundary or gap |
| --- | --- | --- |
| `permissions`, `auth`, `auth_db` | Trusted-peer checks and [native Digest registration](../lab/registrar/README.md) | A source tuple cannot establish a person's identity. No arbitrary database credential lookup in the starter |
| `jwt` and token checks | A restricted host access profile with [synthetic introspection](../lab/access-server/README.md) | An introspection fixture alone cannot establish production issuer, key rotation or revocation behavior |
| `registrar`, `usrloc` | Binding lifetimes, expiry, CSeq checks and [registered routing](../lab/registrar/call-README.md) | Commit registration before lookup. Recheck a binding before use. The simple in-memory fixture loses contacts on restart |
| `nathelper`, `path`, `outbound` | [Received UDP](../lab/registrar-nat/README.md) and [WebSocket flow](../lab/ws-registrar/README.md) scenarios | Contact address, observed source and current connection are distinct. Verify rebind and disconnect cases for the selected transport |
| `tls` and TCP core | [Reliable ingress and upstreams](../lab/stream-proxy/README.md), [TCP/mTLS to Asterisk](../lab/stream-asterisk/README.md) | Check framing, certificate identity, connection ownership and reconnect. Do not downgrade to UDP after failed TLS validation |
| `websocket`, `xhttp` upgrade | [WS/WSS browser edge](../lab/browser/README.md) or native WS registrar | The browser lab uses Asterisk for phone registration. Test native registrar behavior separately |
| SIP DNS resolution | [Pinned SRV and address lookup](../lab/dns/README.md) | A restricted target check cannot stand in for arbitrary NAPTR, SRV, failover and refresh policies |
| `pike`, `ratelimit` | [Native UDP admission](../docs/udp-admission.md) | Bounded process controls. Size external traffic protection and test overload separately |

**Registration example.** A phone registers, changes its UDP mapping and
then receives a call. Assert that the new source is authorized, an old
retransmission cannot restore the old mapping and the call goes to the
current binding only. Test expiration separately from an established
dialog's teardown. A 200 REGISTER alone proves none of these properties.

## Media, privacy and features

| Kamailio area | What moves to KSIP | Important boundary or gap |
| --- | --- | --- |
| `rtpengine`, `sdpops` | [Native relay control](../lab/media/README.md) with an external RTPengine | Validate offer, answer, RTP in both directions and deletion. The guest never processes RTP |
| Branch-specific media | [Forked media](../lab/media-fork/README.md) and [late offers](../lab/media-late/README.md) | The fork fixture assumes direct, single-dialog endpoints. Losing-branch cleanup must preserve the winning stream |
| WebRTC interworking | [Browser media fixture](../lab/media-browser/README.md) | A fixed test ingress and synthetic endpoint exercise a different path from the multi-phone PBX lab |
| `topos`, `topoh` | [Access Via and route privacy](../lab/topology/README.md) | Scoped aliases and restoration. From, To, Call-ID and SDP remain visible. Process-local mappings do not survive restart |
| `presence`, `pua`, event packages | [Synthetic registered phone subscriptions](../lab/desk-phones/README.md) | Verify each required event package, expiry and NOTIFY path. No general presence-server or physical-handset acceptance |
| PBX features and transfer | [SIP.js test phones](../lab/browser/app/README.md) and Asterisk | Forwarding, DND, blind and attended transfer are end-to-end scenarios involving the PBX. They are not built-in guest methods |

For an attended transfer, check the consultation dialog, REFER with
Replaces, the surviving parties' media and teardown of the old legs. A
successful REFER transaction alone does not prove the parties can hear
one another.

## State, services and operations

| Kamailio area | What moves to KSIP | Important boundary or gap |
| --- | --- | --- |
| `http_client`, `http_async_client` | [Named service operations](routing-api.md#named-service-operations) and a bounded continuation | Only approved requests. No guest-selected URL or generic HTTP server |
| `sqlops`, `db_postgres`, `db_mysql` | [PostgreSQL and MariaDB adapters](../lab/services/README.md) | Parameterized read-only lookup. No SQL strings, database credentials or arbitrary writes in the guest |
| `htable`, `ndb_redis`, `cachedb` | Local variables for one decision, native state for supported durable or shared behaviors | No general shared hash table or Redis command API in the router world |
| `tsilo`, asynchronous suspension | [Offline parking](../lab/parking/README.md) and [deferred policy](../wit/deferred/policy.wit) | A registration or wake-up must revalidate the exact pending call. No unconstrained late branch append |
| `dmq`, `dmq_usrloc` | [Two-process registration exchange](../lab/cluster/README.md) and [same-host registrar lab](../lab/cluster-sip/README.md) | Cross-process checks leave independent-host failover, live socket migration and transaction recovery open |
| `acc`, CDR delivery | [Native accounting outbox](../docs/adr/cdr-delivery.md) and [restart fixture](../lab/cdr/README.md) | Reconcile uncertain delivery and deduplicate by event ID. External billing requires independent verification |
| `xlog`, `siptrace` | [Bounded host console](../crates/ksip/src/logging.rs) and isolated lab captures | Guest `log` is unsupported in the router API. [HOMER / HEPv3](../README.md#homer-ui) is **Planned** |
| `ctl`, `jsonrpcs`, `cfg_rpc` | Specific [local drain controls](../lab/dispatch-health/README.md), [signed reload](../docs/adr/signed-reload.md) and [shutdown drain](../lab/maintenance/README.md) | No general remote module-control API. Scope each operator permission separately |

## Plan a migration by call flow

Create a row for every externally visible outcome. Include which side can
start the flow, what it is allowed to change and how to recognize an
unintended duplicate. Use synthetic peers and disposable credentials.

| Scenario | Positive assertion | Negative or race assertion |
| --- | --- | --- |
| New call | One logical downstream branch for the selected peer | Repeated INVITE cannot create a second independent call |
| Group routing | A's explicit 503 precedes the first B INVITE | A silent primary cannot trigger an unsafe retry |
| Lookup | One allow decision for the admitted extension | CANCEL beats a late allow. No outbound INVITE |
| Signed update | A fresh call uses the new policy | Existing work remains pinned. Invalid candidate leaves the previous generation usable |
| Deferred call | One eligible registration wakes the right call | Duplicate wake, timeout and wrong identity cannot append another branch |
| Media | Answered call has two-way decoded audio | Failed or cancelled branches release their own resources |
| Shutdown | Active dialog can finish during drain | New work is refused and unresolved effects remain visible |

When comparing captures, normalize random identifiers while preserving
their relationships. Compare status order, branch counts, target class,
tags, route sets, media direction and durable effects. Avoid copying
credentials or complete payloads into public evidence.

The [reference lab](../lab/reference/README.md) distinguishes strict
comparison from an approved migration exception. For one early CANCEL
race the migration gate allows a single additional 180 from KSIP. Preserve
the strict mismatch when reporting results. A change in any other case
requires its own review.

Before rollout, rehearse rollback with a live call, a pending lookup and
an unreachable dependency. Start with [security boundaries](../docs/security-boundaries.md)
and the [release inventory](../docs/release-inventory.md). Record the exact
server, component, config and peer versions for each result.
