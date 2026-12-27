# Upstream-confirmed access on an isolated network

## WebSocket termination

The native WS and WSS listeners record one terminal category per flow
successfully delivered to the owner. A failed HTTP upgrade or failed
handoff of the opening event stays in the handshake counters. An established
worker records its terminal category before it clears the liveness flag.
If the terminal event queue is full, the count and cleared flag still
survive. No address, close reason string, account or SIP data is retained
in these counters.

After receiving Close, KSIP flushes the queued Close reply once, within
the existing one-second socket write timeout. It stops sending application
data immediately. The two-leg browser bridge also sends an empty Close to
the opposite peer so the first peer's text stays local to its connection.
This implements [RFC 6455 section 5.5.1](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.1).
A broken socket can prevent delivery. A failed flush does not reclassify
the initiating Close or trigger a SIP replay.

The access server reports cumulative `Flow close counters` separately
for WS and WSS. Each listener reports a changed snapshot at most once
per 15 seconds and writes any unreported change at shutdown. Handshake
updates have independent clocks. Counts saturate at the maximum unsigned
64-bit value and reset on process start. Individual fields can be read at
slightly different instants while workers are active.

| Counter | Interpretation |
|---|---|
| `peer_normal` | The peer sent an empty Close or code 1000. |
| `peer_protocol` | The library delivered a Close event with code 1002. Tungstenite 0.30 also converts forbidden codes such as 1005 to 1002. A capture is needed to distinguish those inputs. |
| `peer_other` | A different peer Close code reached the worker. |
| `abrupt` | The read ended with EOF, reset or connection abort without a Close exchange. |
| `read_io`, `write_io` | Transport errors during reads or writes. Ordinary read polling timeouts keep the connection open. |
| `protocol`, `capacity` | Local framing or encoding error, or the WebSocket size bound was exceeded. |
| `invalid_sip` | SIP parsing or outbound validation failed. |
| `event_queue`, `output_closed` | Inbound handoff failed, or the output sender disappeared. |
| `rate_limit`, `shutdown`, `other` | Frame budget exceeded, local stop requested, or an uncategorized exit. |

For a dropped call, compare consecutive snapshots from the same process
and listener with the client and PBX event times. A counter delta alone
cannot identify a call or attribute a failure to a particular network hop.
Run `scripts/ws_close_wire.py KSIP_BINARY ACCESS_WASM` with Python 3 in
a network-isolated Linux Docker container from the repository root. The
fixture uses the public test TLS identity and verifies the server name.

## Decision

An opt-in `[access]` profile owns one configured UDP socket toward a trusted
PBX. It has a separate event loop in the `browser-edge` build. A local
password registrar, a general proxy, transport overrides and reload cannot
share this profile. The profile has no arbitrary guest network interface.
The [control-plane lab](../../lab/access-server/README.md) exercises the
binary with a compiled policy, a synthetic identity service and a PBX.

The host checks the configured domain, allowed alias, introspection response
and native flow. It submits sanitized requests to a fixed-target WASM policy.
Before sending a REGISTER or answering a Digest challenge it checks a fresh
protected credential snapshot. It commits the location and device proof
only after a correlated PBX success. The effective lifetime is bounded by
the requested interval, the grant in the matching Contact or Expires header,
and the authorization lifetime. Closing the transport invalidates the live
binding. This can leave a PBX contact until its own expiry.

## Deployment boundaries

- Use a private, isolated network for plain SIP, WS and HTTP. Restrict the
  PBX socket by network policy. Exact source address matching provides no
  cryptographic authentication. A public deployment needs independent
  transport and identity review.
- Keep the policy component and credential file beside the TOML file.
  Snapshot format version 1 has a Unix `created_at_unix` timestamp and an
  `accounts` array of exact authorized usernames and passwords. The file
  must be regular, owned by the service UID and inaccessible to group and
  others. Atomically replace it from a trusted credential source before
  the declared maximum age, at most 300 seconds. Mount the directory so
  the replacement is visible to the refresh worker. No fallback extends
  an expired credential.
- An empty `dial_users` list disables ordinary calls. A populated list
  authorizes only the named extensions and requires a configured advertised
  route for each enabled WS or WSS listener. Header-supplied destinations
  do not expand this list. This profile uses direct PBX WebRTC media.
- Mobile push is single-tenant. `parking_host` names the PBX parking contact
  authority. Bindings, refreshes, removal and call events retain the exact
  qualified mobile address `sip:m-user.tenant-code@domain`. Android checks
  this address against the signed-in account before showing a call. The
  administrative introspection header is independent of that routing code.
  Existing clients must register again when migrating unqualified bindings.
- Give the process a private writable directory (0700) for the 0600
  effect journal. The writer reserves each ID before transmission.
  The default of 4,096 IDs can be raised to 1,048,576 with
  `access.push.journal_max_ids`. Bounded record reads and an ordered
  digest index preserve old reservations without loading the raw file
  into memory. A pending wake holds both an ID and bytes for its cancel.
  A reserved ID remains consumed after a crash. A full, locked or corrupt
  journal fails closed. Gateway acceptance cannot prove handset delivery.
  The [offline audit procedure](../push-journal.md) reports capacity and
  unmatched reservations. Provider reconciliation and automatic retirement
  of IDs remain open.

Each newly admitted native wake reserves capacity for its exact matching
cancellation. At 4,095 records an otherwise idle writer can still accept
a registration, but cannot start another wake. A matching cancellation
consumes its held slot. A definitive non-send releases the hold without
removing the wake ID. A lost gateway response keeps the hold. A restart
discards transient holds alongside the live transactions and retains every
persisted ID. This protects the record budget only. Queue saturation, a
disk failure or an unreachable gateway can still prevent cancellation.

## Push results while a phone is offline

The native owner correlates a completion with the exact pending wake ID,
wait index and transaction revision. Queue admission is provisional.
Only the first terminal callback for that wake can settle it. Binding
publications and cancellation callbacks cannot complete a wake.

| Outcome | Handling while the original wait is active |
|---|---|
| Accepted with at least one target | Keep the deadline. An authenticated registration must still claim the wait. |
| Valid accepted reply with zero targets | Send 480 and close the wait. Submit a single cancellation for the accepted gateway event. |
| Journal failure, local rejection, pre-send expiry or suppression | Send 503 and close the wait. There was no gateway attempt to cancel. |
| Lost or malformed reply, transport failure or uncertain disposition | Preserve the original deadline. Never retry. The device can still register, and closing the wait still requests cancellation. |

A failure after ringing uses the same local To-tag, native final cache,
ACK processing and retransmission timers. Releasing the wait also removes
the registration fingerprint and outstanding policy claims. CANCEL,
expiry or a committed branch wins over a later wake completion. The
durable ID remains reserved even when the network outcome is uncertain.
A failed cancellation cannot establish that the provider stopped ringing.

## Authorization after a mobile wake

When several phones are offline for one tenant and address, KSIP pins
the most recently confirmed retained mobile registration. A tokenless
refresh of an existing mobile identity updates that order. Disconnecting
changes the device proof without increasing its priority. A separate
snapshot of the empty address supplies the registrar revision for the
policy request and the wait. Immediately before creating the wait the
owner repeats selection and checks both revisions. A lost observation
cannot silently redirect the call to a different phone.

This is a local approximation of the gateway's most recently updated
binding. The gateway selects independently and returns no device identity
to KSIP. Failed or reordered publications, different retention periods
or a restart can leave the two selections different. In that case a wake
or decline from a different phone cannot claim the wait. The call may
time out. KSIP does not retry the push or broadcast it. A registration
with a marker also cannot be used as an ordinary second branch.

An ordinary registration can commit while the initial `pbx-offline`
decision is pending. The owner checks for that transition before sending
any push. It requires the same authenticated device, tenant and address,
newer device and registration revisions, and exactly one current binding
matching the live connection and Contact. A REGISTER carrying a wake or
decline marker cannot supply that proof. The owner stages the INVITE
and requests the pinned inbound grant below. It checks uniqueness again
before delivery. Since this path never requests a wake, it never sends
a cancellation to the gateway. CANCEL and the admission deadline still
apply while the policy result is pending.

The legacy access component must grant two requests for a parked call.
The initial `pbx-offline` decision permits a push. After authenticated
registration commits, KSIP asks the **same generation** for a
`pbx-inbound` grant before sending the INVITE to the phone. A reload
only changes policy for new calls. The second `on-request` carries the
original canonical INVITE target and the native wait revision. Contact,
push credentials, message bodies and the actual connection stay native.
An authenticated decline ends the wait without requesting delivery.

Checking the registration leaves the wait unclaimed. A bounded worker
has at most two seconds and cannot extend the wait deadline. A newer
registration supersedes a pending decision. Before delivery the owner
rechecks the transaction, scope, device, registration revision and live
flow. A late grant cannot reverse CANCEL, expiration or disconnection.
If policy denies, traps, times out or cannot be queued while the same
wait and proof remain current, the owner returns 503 and cancels the
push. A retransmission replays the final response without another push.

Before upgrading, check both grants with the deployed policy and the
qualified mobile address. A policy allowing only offline admission will
now fail at delivery. Drain active calls and waits before replacing the
process, including on rollback. Keep the matching previous image and
policy together. Rolling back to a host without this check also removes
the second authorization. This profile handles one identified offline
device. It cannot append branches to an arbitrary active fork.

## Typed registration continuations

A strict routing component can additionally export
[`ksip:deferred/policy@0.1.0`](../../wit/deferred/policy.wit). The two
normal routing grants above remain required. The optional interface
allows the guest to remember its decision across a wait and to distinguish
an authenticated wake from a registration that won the lookup race.

1. After the offline grant, `admit` receives the generation, canonical
   Request-URI, native transaction revision and registration baseline.
   Returning no continuation refuses the wait. The schema must match
   initialization and the state must fit in 256 bytes. An invalid
   continuation or refusal produces 403 without a push.
2. The host holds that state under its existing wait ID and generation
   lease. After registration and the inbound grant, `resume` receives
   the saved state, generation, URI, wait revision, current registration
   revision, trigger and remaining wait time in milliseconds. Its only
   choices are append and deny. A denial or error with a current proof
   follows the existing 503 and cancellation path.
3. A grant authorizes only the single binding proposed by the owner.
   No flow, Contact, transaction handle, credential or alternate target
   crosses the interface. The owner repeats the native checks before
   delivering a branch and releases the saved state on wait closure.

Each callback runs in a new initialized Wasmtime instance with the strict
runtime limits. No request resource is active. Two invocations can occur
within one policy job and share its two-second acceptance deadline.
The guest cannot extend the native wait, resume a terminal transaction
or replay committed effects. A policy trap cannot trigger legacy fallback.

The first typed generation can activate while older waits drain using
their original policy. Live replacement of a typed generation by a
component lacking the interface is rejected before publication. Unknown
versions and malformed exports in this namespace are rejected at load.
For process replacement, verify the image and component together. An
older host can ignore an extra component export. The access deployment
must retain a matching host and guest for rollback.

## Two phones already registered

An access policy with the optional
[`ksip:deferred/live-fork@0.1.0`](../../wit/deferred/policy.wit)
export can admit a pair of WS or WSS phones for the configured PBX
parking address. The component must also export the deferred and
late-fork interfaces. Existing components keep their single-live-target
requirement. One live phone still uses the ordinary inbound call path.
The new path does not apply to arbitrary SIP targets or dispatcher calls.

For two or more eligible contacts, the owner selects the first two
distinct mobile devices and flows in the registrar's INVITE order.
Each must have a current upstream authorization and an ordinary
registration. Wake and decline markers cannot nominate a branch.
The guest sees the qualified Request-URI, generation, transaction
revision and address registration revision. The ordinary `pbx-inbound`
grant and a separate `authorize` returning `append` must both succeed
within two seconds under the pinned generation. No push, wait, saved
continuation or locally generated 180 is involved.

The owner checks both proofs, credentials, current addresses, flow
identities and revision again. A changed snapshot gets 480. Denial or
trap gets 403. Expiry or an unavailable queue gets 503. CANCEL wins
against a pending decision. On success native staging must complete
for both INVITEs before sending either. Network delivery remains
independent. Both branches use the existing fork timers, sibling
cancellation and per-dialog routing. The two-device limit is fixed.

Authenticated WS and WSS Contact preferences are local registration
metadata. An omitted `q` means 1000 thousandths. Values from zero to
one use at most three decimal places. Higher values precede lower ones,
then the URI breaks ties. An absent `methods` allows any method.
An explicit list has at most 16 distinct SIP tokens of up to 32 bytes.
A list containing commas must be quoted. Both preferences are removed
from the upstream REGISTER before policy and Digest processing.

An otherwise current binding that excludes INVITE may still identify
its sender. It cannot receive an initial INVITE, even if it is the only
live device. The same rule applies to an authenticated wake and is
checked again after the policy decision. For a known mobile parking
alias with active registrations that all exclude INVITE, the trusted
PBX gets a native 480 without a push or policy dispatch. A subsequent
refresh cannot cause a retransmission of that transaction to ring a
phone during response retention. A new request can use the refresh.
A decline applies to the wait,
so it does not require the ability to receive an INVITE. Previously
unsupported Contact parameters now affect selection. An older host
may reject such registrations during rollback.

Live removal of the export is rejected. An upgrade to a denying policy
must retain all three exports. For rollback drain the calls, refresh
the credentials and restore the previous host and guest together.

## A second registered mobile device

A strict component may additionally export
[`ksip:deferred/late-fork@0.1.0`](../../wit/deferred/policy.wit).
The default and the base typed policy keep their single-device behavior.
Enable the extension in the access fixture by building with both
`KSIP_WS_DEFERRED=1` and `KSIP_WS_LATE_FORK=1`. The host validates
the base and additional signatures at staging and rejects a live downgrade.
To roll back to an earlier host, drain and replace the host and guest as
a pair. Refresh the authorized credential snapshot before either startup.

After a first WS or WSS branch commits, the same native owner retains
its wait quota, original deadline, policy state and generation. It closes
the push intent once. The owner immediately checks for an ordinary mobile
registration that arrived during the first authorization. A different
device advancing the AoR revision does not revoke an otherwise unchanged
first binding. A replaced device revision, stale flow or expired Contact
cannot use the old grant.

For a newer, distinct mobile binding on the same tenant and AoR the
owner selects the highest-ranked eligible INVITE Contact in the current
registrar snapshot. The worker requires normal inbound authorization,
typed registration resume and the explicit `authorize` callback. The
guest sees a registration event without the Contact or socket. Each
decision expires within two seconds and no later than the original wait.
Immediately before commit the owner repeats selection and checks the
same event, revision, flow and native transaction. A changed candidate
needs new authorization. Denial, trap or timeout closes only the second
opportunity. A native final or CANCEL invalidates pending work.

The engine stages the second INVITE with its own Via and listener,
then creates a parallel fork under the existing transaction. Either
branch may answer. If both return 2xx the two dialogs retain their
own tags and endpoint affinity through ACK and BYE. No third branch
can be added. This profile relies on PBX-owned media. It does not expand
an existing dispatcher or relay-managed fork, broadcast an initial wake
to several offline devices, provide durable wait recovery or implement
guest-selected deadlines, rearming or terminal callbacks.

## In-dialog requests

The access owner retains each real Contact and exposes a proxy address
on the opposite leg. A request using that address must resolve to a
single matching dialog on the original endpoint. A WS or WSS Contact
may add or omit the bare outbound flag `ob` during a re-INVITE. The
transport, host and port must still match. This does not implement
general SIP Outbound routing or authorize a replacement connection.

Only the configured PBX may send a bodyless UPDATE on an admitted
WebSocket leg. A unique tagged provisional response can establish the
early target before the final INVITE response and ACK. The Contact on
UPDATE, when present, must match the retained target. Changing the
target, adding SDP, or using an ambiguous fork is denied. The alias
lookup precedes the native transaction comparison. A matching retry
receives the cached response without a second WebSocket delivery.

Non-success INVITE ACK matching uses the original transaction even
after BYE retires the dialog. A transfer notification retry must match
both a previously admitted notification and its live transaction.
The [loopback wire lab](../../lab/access-server/README.md) exercises
these boundaries and rejects changed requests on the same branch.

## Consequences

The single-owner model keeps policy decisions separate from SIP timers,
transport identity and committed effects. It also means process loss
discards active dialogs, live registrations, inactive device references
and parked calls. The journal prevents blind resubmission of the same
effect ID. It cannot restore call state. Cross-node recovery, rolling
upgrades, production capacity and complete mobile interoperation remain
open gates in the [replacement ledger](../replacement-progress.md).

## Browser access through a TLS proxy

A private WS listener may name a single trusted TLS proxy using
`websocket.trusted_wss_proxy`. The proxy must replace the incoming
`X-Forwarded-Proto` header. Only a connection from that peer with a single
`https` or `wss` value gains secure SIP transport semantics. Keep this
listener isolated. The hop between the proxy and KSIP carries plaintext.
When dialing is enabled, configure both `access.ws_advertised` and
`access.wss_advertised` so return requests have a route for each transport.

The host accepts bare SIP.js blind transfer targets and resolves a SIP.js
attended transfer only for the registered Contact alias. The quoted
extension or local address of record is untrusted. The host requires a
tenant-authorized destination and an existing consultation on the same
flow with the matching initial URI, Call-ID and both tags. A multi-tenant
installation must supply `access.tenant_dial_users` covering all tenants.
The PBX still owns dial plan isolation.
