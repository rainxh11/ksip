# Registrar foundation

This bounded, in-memory repository accepts an explicit allowlist of exact local AoRs and an already authenticated principal. `register` checks principal equals requested AoR and validates a complete batch before a single commit. Bindings are returned in descending q (thousandths), then URI order. Expiry uses caller-provided monotonic seconds with checked arithmetic; zero expiry removes one contact and `Changes::Wildcard` removes all. Empty contact lists query without changing sequence state. URI validation is a conservative subset, not full SIP grammar.

The repository rejects equal or older CSeq for a retained Call-ID on mutations. The SIP transaction layer must deduplicate retransmissions before invoking it. Sequence history is retained through the latest active contact expiry plus a bounded replay window (default 300 seconds), and reclaimed afterwards; older replays can no longer be detected. Per-AoR history and contacts have fixed limits. Expired contacts are filtered during lookup and reclaimed on the next successful update. `&mut self` serializes each operation. `register_with` stages one AoR, invokes a pure response-preparation callback, and commits only on success. Callers must synchronize concurrent access, reserve response-cache capacity, and never perform network I/O inside the callback. The caller must use a single nondecreasing clock per instance and supply authenticated identities, never trust user-supplied principal strings.

The optional `auth` module verifies a strict SHA-256 Digest `qop=auth` subset using HA1 values, constant-time response comparison and bounded one-use random nonces. The host must bind challenges to validated To/From identities and the source socket, deduplicate transactions before authentication, and never log credentials, authorization or nonce material. Unsupported algorithms and Digest parameters fail closed. Nonce and sequence state are process-local and do not survive restart. No network handling, persistence, cross-restart replay protection, registration event distribution, or full RFC Contact equivalence is implemented. The initial synthetic allowlist can use `sip:alice@sip.lab.invalid` and `sip:bob@sip.lab.invalid`.

### Flow metadata and committed events

`register_with_metadata` accepts bounded, already-validated host routing metadata
for contacts in the same update. Connection IDs are nonzero process-local values;
the legacy `flow` field must contain the same ID in canonical decimal. Path entries
are bounded SIP URIs, not unparsed header values. Outbound instance and reg-id must
appear together and require a flow. This is storage and validation only: it does not
parse SIP Path/Outbound headers, negotiate RFC extensions, or send on flows.
`received` is host-observed network metadata; callers must not trust guest or SIP
headers for flow ownership. Method restrictions use case-sensitive SIP tokens;
an empty list is unrestricted. Active candidates sort by descending q then URI.

`register_flow_with_metadata` stages a direct WebSocket update with an
authenticated address of record, canonical device instance and reg-id.
Supply identity metadata even for an expiry of zero. The tuple survives
a Contact URI change. Siblings with different reg-ids can share that URI.
The callback sees routing bindings and must finish before the update commits.
The server handles Digest, negotiation, flow ownership and cached responses.
See the [direct-flow decision](../../docs/adr/registered-websocket.md).

`register_with_metadata` produces an event only after response preparation succeeds
and the change commits. For deferred wakeup, insert the watcher, take `snapshot`
under the same registrar synchronization, then process both that snapshot and all
committed events outside the lock. `recheck` rejects a changed revision and always
rechecks expiration and method. All writers must use an event-producing API for
this protocol; legacy `register`/`register_with` do not emit events. An event is a
hint, not authorization or a reservation to send. Synchronize transport liveness
and invalidate disconnected IDs before sending; IDs must be unique across all
connection listeners and never reused during the process lifetime. Existing UDP
bindings without flow metadata are unaffected. Flow invalidation removes matching
bindings and returns events, without forgetting registration CSeq history. No state
survives restart and no cluster ownership or durable event delivery is provided.
