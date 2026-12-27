# Synthetic Kamailio access comparison

This is a real Kamailio 6.0.1 proxy, independent of the KSIP implementation.
It runs entirely on container loopback with synthetic identities and HTTP
introspection. It is a narrow comparison fixture, not a deployable access SBC
or evidence of KSIP acceptance.

From the repository root in PowerShell:

```powershell
./benchmarks/asbc/access/kamailio/build.ps1
./benchmarks/asbc/access/kamailio/run.ps1
```

The build stages four checksum-pinned Debian amd64 packages under ignored
`.packages/`, then builds `ksip:bench-access-kamailio` with `--network none`
on the existing `ksip:benchmark-kamailio` base. The three Kamailio module
packages are `6.0.1-1+deb13u2`; libjson-c5 is `0.18+ds-1`. Package downloads
are public dependency acquisition on the host, outside Docker build/run.
Retain `.packages/` as an offline dependency store. No Rust code is built.
The inherited Debian reference image is intentionally retained for this
comparison; the KSIP Alpine runtime is not changed.

The run script uses a read-only container, writable ephemeral `/tmp`, 512 MiB
memory, at most 64 PIDs and `--network none`. The fixture also checks that
`/.dockerenv` exists and the only network interface is `lo`. It starts
Kamailio as an unprivileged user. There are no host ports or external services.

## Import and mount contract

Mount the public repository `scripts` directory at `/scripts:ro` and
`benchmarks/asbc/access` at `/access:ro`. Set `PYTHONPATH=/scripts:/access`.
Provide writable `/tmp` and invoke Python from the image:

```python
from kamailio.wire import registered_client

with registered_client() as (ws, pid):
    # Registration is authenticated, upstream-confirmed and usable here.
    # UDP 127.0.0.1:5090 is now released for the caller, e.g. SIPp.
    message = ws.recv()  # str
    ws.send("...")    # str
```

`ws` reuses the real SIP-over-WS client from `access_server_wire`; its `.sock`
is available for `select`. `pid` is the live `kamailio -DD` master, leading
its own process group, with all Kamailio workers below it. The context owns
process-group termination, HTTP server shutdown, WS closure and temporary
files. The PID remains stable for the context lifetime. The binding lifetime
is 60 seconds, so keep trials within 45 seconds after registration.

SIP ingress is UDP `127.0.0.1:5060`, WS is `127.0.0.1:5080/ws`, and the only
trusted upstream SIP peer is UDP `127.0.0.1:5090`. Initial inbound requests use
`INVITE sip:m-alice@127.0.0.1:5060` and
`To: <sip:m-alice.blue@local.sip>`. Other upstream ports cannot relay.

`Router`, `WireCases`, `inbound_request`, `response`, and `ws_dialog_request`
are importable for additional isolated tests. `Router` exposes `.ws`,
`.client()`, `.register(pbx)` and `.confirm(pbx, message, peer)` for explicit
pending/success/failure control. Tests never need private source or accounts.

## Authorization and dialog behavior

- REGISTER requires the exact synthetic `m-alice@local.sip` identity, one
  bounded token header, one fixed WS Contact, and successful introspection
  with active status, subject `alice`, tenant `blue`, the expected issuer
  and audience, and a future expiration.
- The local binding is an atomic connection/port/deadline value published
  only after a successful response from the trusted upstream. Its deadline
  is bounded by the requested lifetime, granted Expires and token expiration.
  A revision rejects late upstream success after a newer registration, and
  same-Call-ID registration CSeq cannot decrease or repeat as a new transaction.
- A binding authorizes only its actual WS connection, not another connection
  presenting the same SIP From. Only outbound `100@local.sip` is allowed;
  `999`, other identities/domains and preloaded Route headers are denied.
- Inbound calls resolve only the registered synthetic account. Dialogs pin
  the original flow, direction and tags. ACK and BYE route to fixed trusted
  next hops; attacker-supplied remote targets cannot choose a destination.
  Both WS-initiated and upstream-initiated BYE are exercised. Native tm owns
  transactions, CANCEL and negative-final ACK behavior.
- Token and authorization headers are removed before relay. The fixture
  emits test names and status summaries, not SIP payloads or tokens.

## Registration and scope

Both timed fixtures use a trusted loopback registrar that returns 200 after
token introspection. Timing begins after confirmation. The separate KSIP
functional suite also checks SHA-256 Digest. The pinned Kamailio package
failed that challenge in this fixture and a trial with MD5 reused the CSeq.
Neither retry path contributes to the timed measurements.

The fixture supports one synthetic account and a deliberately restricted
Contact shape, one current binding, up to 60-second registration lifetimes,
and 90-second dialog metadata. Same-Call-ID CSeq history covers the current
registration series. The benchmark has no durable registrar, WSS, RTP,
arbitrary dialing, sibling forking or production rate policy. An opt-in offline parking experiment is described below.
The [feature comparison](FEATURE_SCOPE.md) covers selected subscription and
dialog requests. WS next hops pin an existing native TCP connection using
tcpops. The profile omits Outbound, Path and NAT Contact aliasing.

## Verified evidence (2026-12-27)

The following checks apply to the [registered WebSocket profile](../README.md).

- `build.ps1`: exit 0; actual Linux Docker build with `--network none`.
- `run.ps1`: 14 tests passed, exit 0, including real WS/HTTP/UDP traffic:
  invalid/missing/duplicate tokens, identity and target denials, flow ownership,
  exact trusted UDP peer, pending/rejected upstream REGISTER, expiration and
  removal, stale CSeq, out-of-order registration responses, disconnected flow,
  forged dialog flow/tags, outbound 100 dialog, both inbound BYE directions,
  CANCEL/487/negative ACK, live worker-tree PID and context cleanup.
- The [extended run](FEATURE_SCOPE.md) passed 16 tests, including the original
  14 and new event and dialog checks. The [shared report](../README.md)
  covers SIPp performance.

## Opt-in offline parking experiment

`Router(parking=True)` enables a separate, synthetic-only profile. An inbound
INVITE from the trusted loopback upstream for the fixed account is suspended
when an earlier binding exists but its WS flow has gone away or expired. Native
TM sends 180 and handles retransmissions and CANCEL; one synchronous HTTP POST
to the loopback mock contains the bounded Call-ID and fixed synthetic device
`alice-blue-browser`. The mock returns a fresh random token for each call.
The simulated device receives it from the test harness and echoes it in
`X-Lab-Wake` on REGISTER. The proxy strips this header before forwarding
and only publishes the token with a confirmed binding. At the five-second
recheck, the call requires a matching token, a newer upstream-confirmed
registration and a different live, unexpired connection. A mismatch returns
480 on the parked call. The ordinary `registered_client()` path keeps parking
disabled. No host network or real push service is used.

The wire tests cover duplicate INVITE and one observed correlated wake,
successful replacement-flow resume and response, rejected registration,
wrong-token registration, CANCEL 200 and INVITE 487 followed by registration
without resurrection, and an uncancelled timeout. The race test pauses after
selecting the replacement. CANCEL marks the matching parked transaction
before the recheck can publish its branch. That order initially returned
only CANCEL 200. The recheck now completes the INVITE with 487 and the
test checks that the replacement received no INVITE.
`./benchmarks/asbc/access/kamailio/run.ps1` on the existing image, with
`--network none`, passed 22 tests, exit 0, on 2026-12-27.
This is functional evidence only, not a load measurement or KSIP acceptance.

The fixture lacks independent device authentication, persistent binding,
wake delivery guarantees, an idempotency journal, per-account quotas and
cancel notifications. The controlled test covers one ordering. It does
not establish all interleavings with branch transmission or late answers.
A synchronous one-second HTTP timeout can delay processing and leave the
effect outcome unknown.
The mock records received HTTP requests, not actual device notifications. Do not
use this fixture as an equivalent comparison for the complete KSIP push flow.
