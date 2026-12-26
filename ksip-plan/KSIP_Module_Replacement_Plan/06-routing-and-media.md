# 06 — Routing, registrar, SBC and media replacement

## 1. Dispatcher redesign

Split backend registry/health management from selection policy. Native destination service owns configured pool/member ID, URI, transport/listener, attributes, weight, runtime health, probe timestamps, consecutive failures, latency estimates, active-call/branch load, and drain status. Guest receives immutable snapshot of authorized pool and selects candidate(s) with a policy. Host revalidates membership, health policy and limits at commit; reserve/update load atomically if required. Distinguish active dialog counts from in-flight branch counts. Release accounting in all final/cancel/error paths.

```mermaid
flowchart LR
 T["Config: pool, member ID, weight"] --> H[Native destination registry]
 P[Native UAC OPTIONS probes] --> H
 D[Dialog/branch lifecycle] --> H
 H --> S[Versioned healthy destination snapshot]
 S --> W[Guest selection policy]
 W --> V[Host validates and reserves candidate]
 V --> X[Transaction forwards]
 X --> D
```

Do not let probing failover or load-based retry bypass transaction semantics.

| Policy | Implementation approach |
|---|---|
| Round robin | Shared native atomic cursor or guest policy on host counter; define across-node scope. |
| Weighted round robin | Immutable weights plus host cursor, deterministic selection. |
| Consistent hashing | Pure guest function over stable eligible member IDs and selected key; account for membership changes. |
| Least loaded | Guest orders by active dialogs/branches, host validates/reserves. |
| Priority / overflow | Rank configured priority and health; retry only permitted failures. |
| Carrier least cost | Guest compares cost/prefix/tenant constraints and produces eligible ordered list. |
| Geographic / latency | Guest uses allowed location/latency attributes; no mandatory GeoIP for ordinary calls. |
| Custom scoring | Arbitrary guest function on snapshot; reject unauthorized or stale target. |

Example input: PBX-01 healthy 24 active calls 8 ms; PBX-02 healthy 12 active calls 11 ms; PBX-03 unavailable. Least-active-call policy selects PBX-02; latency is only a tiebreaker. This is an illustrative selection, not measured performance. No language SDK example is needed.

Use SIP DNS/NAPTR/SRV/A/AAAA rules appropriate to transport and SIP URI; separate selected logical destination from concrete address/connection. Apply TTL, timeouts, outbound allowlists, DNS rebinding defenses and SRV/failover policy. Distinguish probe response health from application call availability. Configure thresholds, hysteresis, jitter and draining.

## 2. Proxy routing baseline

Implement native sanity/max forwards, transactions, responses, CANCEL, ACK, Record-Route/Route, UAC and redirect primitives. Provide guest access to typed message views and authorized target changes, stage edits and serialize once. Track each branch with attempt ID and destination; configurable failure class (transport error, selected SIP codes, timeout) determines allowable retry. Respect SIP final response aggregation and forked 2xx semantics. Never replay a completed original transaction as a new call for failover.

Dialplan, prefix routes, alias, number normalization, group checks, least-cost and custom policy belong to guest code or immutable data tables. For very large shared datasets offer host-side versioned prefix index/cache, not a custom scripting language. Apply normalization only where appropriate, keep original identity for logging/security, and reject unauthorized relay.

## 3. Registrar and NAT

- Native REGISTER validation, authentication hooks, contact updates, wildcard removal and expiry; return authoritative contact list in successful response according to registrar behavior.
- Lookup records using canonical tenant/AoR, method support, expiry and q-value policy; return structured targets including Path and flow handles. Guest can select subset/order; host revalidates.
- Store received source/transport independently from untrusted Contact text. NAT detection is heuristic, not proof. Use received address, rport, Path, SIP Outbound and connection reuse correctly for deployment topology; don't indiscriminately rewrite SIP headers.
- Native WebSocket and reliable-transport framing, connection ownership, keepalive scheduling and closure events. Use configurable TLS certificate validation and peer trust. Scope STUN to signaling needs; for media use relay and separate STUN/TURN where required.
- Pin registrar event emission after binding commit, integrate with deferred transaction manager for late contacts.
- Test refresh, expiration, deregistration, multiple devices, q priority, per-domain isolation, replay/out-of-order updates, TCP/TLS/WS flow loss and cross-node reachability.

## 4. RTPEngine and SDP

Keep the existing RTPEngine media server. Implement its documented control protocol in native Rust with bounded clients/pools, retries only when safe, structured offers/answers/deletes and result validation. A generic media capability can expose operations supported by the configured relay without promising every RTPProxy or RTPEngine feature is interchangeable.

```mermaid
flowchart LR
  A[SIP client A] <-->|SIP| K[KSIP Rust + WASM]
  K <-->|SIP| B[SIP client B / Asterisk]
  K <-->|Control: SDP, offer/answer/delete| R[RTPEngine]
  A <-->|RTP / SRTP| R
  R <-->|RTP / SRTP| B
```

The guest selects whether to relay, which relay pool/direction, codec constraints, media security policy, ICE-related behavior if supported and recording policy if explicitly authorized. The host owns session and branch associations, SDP parsing/serialization, command issuance and cleanup. Do not feed RTP packets through WASM.

### Media operation lifecycle

| Event | Host requirement |
|---|---|
| INVITE with SDP | Allocate/associate offer per branch and rewrite SDP with validated relay result. |
| Provisional/final reply with SDP | Correlate To-tag/branch and offer/answer state; support early media. |
| Late offer (e.g., 2xx with SDP, ACK with SDP answer) | Correlate dialog and negotiation phase; do not treat every reply as answer. |
| re-INVITE / UPDATE | Track new negotiation relative to existing session; avoid deleting established media on failed change. |
| CANCEL or branch failure | Clean only appropriate incomplete branch relay resources; do not delete a live sibling. |
| BYE / dialog cleanup | Release corresponding media session according to role and confirmed ownership. |
| Guest trap, timeout, ambiguous relay operation | Reconcile by session/effect ID, compensate orphan allocations when safe; preserve working calls. |

SDP operations must preserve unknown extensions where possible and support multiple media lines, payload mappings, addresses, direction, ICE, DTLS/SRTP attributes as required. Validate before serialization, cap size, correctly update Content-Length. Test actual RTP relay with fixtures and verify teardown; mere successful SIP 200 OK does not prove audio works.

Music-on-hold, established-call parking, media conference, transcoding/IVR and voicemail are external PBX/media service responsibilities unless explicitly implemented later.

## 5. Topology and security policy

Provide native topology token or stored mapping modes. Use authenticated, opaque tokens with scoped key ID, expiry, tenant, route/connection data and replay policy; avoid exposing internal addresses. For stored mappings persist when cross-node restoration required. Use SIP protocol behavior appropriate to proxy role; do not accidentally turn into a B2BUA by uncontrolled Call-ID/From-tag/To-tag rewriting. Restore only validated data, reject tampered/stale token and never allow arbitrary target injection.

Native ACL and ingress rate limits run before guest. Auth engine implements challenge/verification for supported digest algorithms and nonce expiry/replay; host fetches credential verifier or protected secret without handing key material to guest. Guest decides trusted peers, tenant authorization, caller ID constraints, billing and failover policy within host safety constraints.

## 6. Acceptance

Run reference scenarios for load balancing (health/weight/hash/least load), failover and drain, registrar, NAT, WebSocket, topology restoration, authorized vs denied routing, early/late SDP, codec filtering and fork-specific media cleanup. Include Asterisk backends, SIPp scenarios and RTPEngine. See test matrix.
