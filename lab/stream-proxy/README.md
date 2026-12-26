# Isolated reliable ingress proxy lab

This lab exercises trusted TCP or mutually authenticated TLS ingress and a
fixed UDP, TCP or mutually authenticated TLS upstream through the configured
guest and native transaction engine.
It checks INVITE/100/486, native downstream ACK, CANCEL/200/487, a successful
INVITE/ACK followed by reverse BYE/200 on the same flow, rejection of an
untrusted source port and a same-tuple reconnect while state remains. It also
checks outbound TCP/mTLS, a wrong TLS server name with no UDP fallback, failure
after a send without replay, and distinct inbound/outbound mTLS flows. The
[unavailable destination](../../docs/adr/transaction.md#upstream-service-unavailability)
case also checks that a UDP peer's 503 becomes a clean, tagged 500 on
both TCP and mutual TLS ingress. It checks the downstream ACK, waits
800 ms before sending the caller ACK, then uses the same connection
for a separate CANCEL case. The client fails on an extra response, an
early close or exposure of the downstream Retry-After or marker.

The TLS reconnect check may instead be blocked by the operating system's TCP
TIME_WAIT; this is reported separately and does not prove server-side TLS flow
reuse handling. Certificates are synthetic and generated in disposable volumes.

Build the `ksip-dev:0.2.2` image and the server binary with Forge in Linux Docker
using the external `ksip-stream-target` volume at `/cache/forge-target`. Supply
the already compiled matching proxy component at `artifacts/proxy.wasm`, then
run `sh lab/stream-proxy/run.sh` from the repository root on a Docker host. The
lab has an internal network and publishes no ports. It is not evidence of
Asterisk interoperability or production readiness.

The supported profile requires the exact configured trusted IP **and source
port**; ordinary clients using arbitrary ephemeral ports will be denied. It
uses one fixed next hop, and disallows proxy groups, registrar, media, reload,
dispatcher, WebSocket and service integrations with outbound streams. A closed stream's peer tuple remains
reserved until native transactions and dialogs no longer reference it. Sends
to a disconnected stream are dropped. For successful dialogs the downstream
peer echoes the received Record-Route fields. The caller reverses those
fields for its ACK. The peer uses the original order for its reverse BYE.
Both sides assert that no local Route reaches the other endpoint. See the
[route policy](../../docs/adr/transaction.md#fixed-proxy-stream-route-sets)
for the exact combinations and limitations.
WS/WSS proxying, flow-aware registrar bindings, and migrating an active call to
a replacement connection are not supported. A disconnected outbound flow is
reconnected only after all native references drain; new work receives 503 in
the meantime. SIP messages are never replayed after an uncertain write.

## Reliable flow deadlines

The proxy allows five seconds for the first accepted SIP message after
TCP setup or a verified TLS handshake. CRLF alone cannot extend admission.
After local handling or delivery to the native input queue, the connection
can wait up to 300 seconds between inbound frames. An authorized outbound
flow starts with that idle budget after connecting or completing TLS.
An incomplete SIP frame has a five-second absolute budget. Additional
fragments cannot renew it. Outgoing writes do not extend read deadlines.
Each write and TLS handshake keeps its own five-second budget.

The inbound worker stops after 256 SIP messages. Each listener admits at
most 64 connections. The per-flow write queue holds 16 messages and the
shared proxy queue holds 256 events. Saturation rejects work. An idle
timeout can still end a silent call, and a later BYE cannot recover a
closed connection. Standalone health listeners retain their original
read deadline.

Run the admission probe before the dialog probe. Both bind the same
trusted port. The first probe checks closure during CRLF-only admission
and during incomplete input after a successful local OPTIONS. The
second verifies a reverse BYE six seconds after ACK and CANCEL after
more than five seconds of silent ringing on both TCP and mutual TLS.
The two-leg TLS probe also holds ringing for 5.6 seconds, then checks
that an incomplete upstream response closes the outbound connection
despite repeated bytes. It checks for replay and requires a 503 for a
new request while native references still reserve that endpoint.
