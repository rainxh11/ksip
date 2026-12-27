# Opt-in authenticated WebSocket feature subscriptions

The authorized access-profile scope includes `as-feature-event` from registered
WS/WSS clients. This advances the relevant supplementary behavior without
changing the original blueprint or claiming provider/phone acceptance.

`access.feature_events` enables a dedicated native UDP listener and a fixed
private notifier address, with one optional backup. All endpoints must
be distinct from one another and from the access,
introspection, push and WebSocket endpoints. `service_token_ref` resolves a
separate environment secret at startup; `trusted_isolated_network = true` is
required. These settings stay outside the guest application snapshot.

```toml
[access.feature_events]
listen = '127.0.0.1:5083'
notifier = '127.0.0.1:5093'
# Optional. Omit for a single provider.
backup_notifier = '127.0.0.1:5094'
service_token_ref = 'env:KSIP_FEATURE_SERVICE_TOKEN'
trusted_isolated_network = true
```

Only an upstream-confirmed, currently authenticated registration can subscribe.
The From, To and target must identify that account's configured local alias or
tenant-qualified AoR, with the exact registered Contact and native flow. The
initial request runs through a separate bounded policy queue using the existing
ABI. The guest sees only SUBSCRIBE metadata, a canonical local URI and revision;
headers, body, source address and listener are empty. It must return the exact
configured upstream route grant with no listener override. That grant is an
authorization marker; only native configuration selects the notifier's physical
endpoint. Guest rejection, trap, quota or invalid result cannot widen routing.

The host strips credentials, asserted identities and extension headers before
forwarding. It adds `X-Ksip-Service-Token`, `X-Ksip-Tenant` and `X-Ksip-User` only
on the trusted notifier leg, using the configured secret and committed identity.
The receiving service must verify that assertion; a phone-supplied header grants
no authority. Notifier responses and notifications cannot leak those headers to
the browser. Inbound NOTIFY requires the fixed source tuple and exact native
dialog, tags, Event/id, route, Contact, CSeq and live registration proof. An early
NOTIFY may establish the provider tag before the SUBSCRIBE final response.

## Initial subscription failover

The primary and backup must belong to the same trust domain. Both receive
the same service assertion. A new subscription always starts on the primary.
The host can switch once on a matched 408, 500 or 503, or after 2.5 seconds
without a reply. A provisional reply cancels the silence timer. A refusal
such as 403 is final. A retransmission on the same UDP branch reuses its
bytes. Switching providers generates a new Via branch, retains the client
transaction and sequence, and keeps the original 32-second deadline.

An early NOTIFY binds the provider before the final response. The owner
never moves a refresh or unsubscribe to another endpoint. After a switch,
only the selected source tuple may send the final response or a NOTIFY.
Responses must match the current Via chain and dialog. Registration expiry
or a disconnected device removes the right to retry. The [combined wire
trial](../../benchmarks/asbc/access/directory/README.md#combined-signaling-trial)
covers the failure cases with two synthetic providers. A server that
processed a request before losing its reply may retain its own remote state.
Providers must reconcile such state or allow it to expire.

## Local check-sync command

An operator can opt into one vendor-specific, unsolicited notification for
one account. The host owns this action. A routing guest cannot invoke it,
read its secret, choose an event or supply a destination. Add the following
table to a working feature configuration only on an isolated test instance.

```toml
[access.feature_events.command]
listen = '127.0.0.1:5084'
token_ref = 'env:KSIP_OPERATOR_TOKEN'
sip_user = 'm-alice'
tenant_code = 'blue'
```

Supply a separate random 32–128 character alphanumeric bearer token at
startup. Keep it out of command arguments, configuration and logs. The
listener accepts IPv4 localhost only. Do not publish it through a proxy.
Remove the table and restart to disable it.

### Check registration without contacting the device

From the same network namespace, send HTTP/1.1 `POST /v1/registration`
with the same bearer token and JSON headers as the notification request.
The body contains only the configured SIP username.

```json
{"Id":"m-alice"}
```

HTTP 200 means the native owner found one eligible registration for the
configured tenant and user at the time of the check. The response contains
no address, identity or device details. HTTP 412 means the owner could
not confirm a unique live registration or accept the query. HTTP 400
covers malformed and unauthorized requests. A timeout gives no result.

A lookup emits no SIP request, consumes no notification slot and works
while a previous command awaits its reply. It does not reserve a flow.
The next notification makes its own checks.

### Notify a registered device

From the same network namespace, send HTTP/1.1 `POST /v1/notify` with
`Authorization: Bearer <token>`, `Content-Type: application/json`, one
Content-Length and this JSON body.

```json
{"Id":"m-alice","CommandText":"check-sync"}
```

The SIP username must match the configured account. The native owner
rechecks the tenant, credentials, registration revision, expiry and unique
live flow. It sends a bodyless NOTIFY over that connection using the
confirmed Contact as the request URI. If two devices qualify, it refuses
the command. The host never dials the advertised Contact.

| HTTP result | Meaning |
| --- | --- |
| 200 | The host queued one message. The endpoint may still reject or miss it. |
| 400 | The request failed the format, credential or command checks. |
| 412 | No unique current registration, a pending command, rate limit or local queue failure prevented submission. |
| Connection closed without a result | Outcome unknown. Check device state before issuing another command. |

The [ntex listener](ntex-listeners.md) allows 32 concurrent connections
with one queued handoff. It limits headers to 4 KiB and the body to 1 KiB,
and gives reading and handoff two seconds each. The
native owner permits one outstanding command and at most one send per
second. Only a matching final response on the same flow, disconnection
or the 32 s deadline releases the slot. There is no automatic replay or
durable queue. This test uses a simulated endpoint. Real devices may
interpret `check-sync` as a request to reload configuration or restart.

## Limits and recovery

Native state owns 128 watches globally, eight watches/pending requests per flow,
512 retained transactions, 1.5-second policy deadlines, 32-second transactions,
bounded UDP retransmission, response replay and 16-KiB packets. The shared event
validators bound bodies to 8 KiB and expiry to one hour. Reliable WS/WSS delivery
does not use SIP retransmission. Dialogs, pending policy and transaction caches
retain their immutable generation. Every send and replay rechecks the captured
device/registration revision, current credential authorization and exact flow.
Refresh, removal, expiry or disconnect invalidates old proof; a registration
refresh requires a fresh subscription rather than silently adopting a revision.
Expires zero and terminated NOTIFY retain only bounded transaction replay state.

The separate socket deliberately avoids the voice-upstream coordinator: a guest
cannot retarget it, and a notifier packet cannot enter the call routing path.
Existing REFER/NOTIFY call-dialog handling remains with the call owner. Presence
and dialog packages remain denied on WS; the existing UDP desk-phone scope is
unchanged.

`benchmarks/asbc/access/subscriptions.py` exercises actual WS and UDP sockets,
synthetic HTTP introspection and a SHA-256-challenged upstream registration with
the Rust, Go and C# benchmark components. `--timers` additionally checks native
UDP retransmission and timeout. A pending refresh stops transmitting when
its watch expires. Its client still receives a 408 at the transaction
deadline. The timer check reuses the Call-ID with a new client tag and
requires that the old timeout leave the new dialog intact.
All traffic is isolated with Docker `--network
none`; generated credentials live only in a temporary private directory.

This is a fixed single-node proxy, not a feature-state service or general event
server. Source-tuple trust requires the configured isolated network; exposed UDP
spoof resistance is not established. The XML envelope is bounded but feature XML
semantics, real notifier assertion verification, WSS feature interop, DND and
forwarding synchronization, physical phones, shared provider state, process restart,
load/soak and production readiness remain separate acceptance gates. Remove the
feature configuration and drain/restart to disable; older releases reject it.
