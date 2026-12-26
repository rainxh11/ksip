# Isolated reliable ingress proxy lab

This lab exercises a trusted TCP or mutually authenticated TLS client through
the configured guest and native transaction engine to a synthetic UDP upstream.
It checks INVITE/100/486, native downstream ACK, CANCEL/200/487, a successful
INVITE/ACK followed by reverse BYE/200 on the same flow, rejection of an
untrusted source port and a same-tuple reconnect while state remains. The
TLS reconnect check may instead be blocked by the operating system's TCP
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
uses a fixed UDP next hop, and disallows proxy groups, registrar, media and
service integrations for stream routing. A closed stream's peer tuple remains
reserved until native transactions and dialogs no longer reference it. Sends
to a disconnected stream are dropped, not retried or redirected. The reverse
BYE probe uses an explicit synthetic Route and the already established flow;
mixed-transport Record-Route interoperability has not been established.
Outbound TCP/TLS, WS/WSS,
flow-aware registrar bindings, and arbitrary reconnection or cross-transport
call recovery are not supported by this slice.

The current connection owner closes a flow after a five-second absolute read
deadline without a complete message or keepalive, and after 256 SIP messages.
This is not a long-lived dialog guarantee: a later reverse-leg request cannot
recover or replace a closed flow. Each listener admits at most 64 connections;
each connection has bounded frame input and a 16-message output queue. Read,
write, and TLS handshake operations have five-second deadlines, and a failed
write is never replayed automatically. The proxy event queue is bounded to 256
events and rejects work on saturation.
