# Direct calls between registered WebSocket clients

Accepted for the single-node lab on 2026-12-26. This extends the native
registrar with a direct-flow subset of [RFC 5626 §6](https://www.rfc-editor.org/rfc/rfc5626.html#section-6).
The [wire suite](../../lab/ws-registrar/README.md) exercises the boundary.

## Registration and ownership

Authenticate each REGISTER with a fresh, connection-bound Digest challenge.
For a directly connected WS or WSS client, negotiate Outbound with a
single Via, no Path, support for outbound, a UUID instance and positive
reg-id. A successful negotiated registration requires outbound in the
response. Use the authenticated address of record, canonical instance and
reg-id as the binding key. A new socket or URI can replace that binding
at capacity. Distinct reg-ids can share a URI. Registration sequence checks,
response preparation and the binding update must succeed together.

Keep legacy Contact ownership checks on the conventional path. A superseded
socket cannot unregister its replacement, replay an obsolete cached success
or remove the new binding when the old connection closes. Refuse transport
downgrades. Keep credentials, connection handles and routing proofs native.

## Opt-in calls

Only enable `websocket.registrar_calls` with the isolated registrar and
a location routing component. It defaults to false. Require explicit IPv4
listeners on the registrar advertised IP. Use the actual listener port and
mode for Via and Record-Route. Configuration rejects mixed deployment profiles
including PBX access, persistence, clustering, media services and hot reload.

Before dispatch, match the caller's address and Contact to its live socket.
Choose the highest-priority eligible nonzero-q destination on a different
flow of the same security mode. Save both registrar revisions, flow
incarnations, recipient URI and immutable routing generation. Revalidate
after the guest returns. A stale proof cannot authorize a send. Never
resolve an arbitrary Contact host or redirect a failed send to a new flow.

The native transaction owner keeps reliable timers and handles ACK, CANCEL
and BYE. A confirmed dialog retains the original pair of connections while
both remain live. A registration move affects new calls only. A disconnect
cannot transfer a dialog to another connection. Drain active calls before
rolling back to the registration-only profile.

## Scope

This decision excludes Path through another proxy, GRUU, STUN, mixed WS/WSS
calls, cross-node recovery and upstream PBX routing. It grants no general
Outbound interoperability or media acceptance. The separate private access
deployment keeps its own routing component and configuration.
