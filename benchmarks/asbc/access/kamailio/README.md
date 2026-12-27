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

## Authorized comparison difference and limits

For this independent benchmark, the upstream already trusts the proxy on
its isolated loopback socket. It returns REGISTER 200 directly **after token
introspection succeeds**, without a Digest challenge. This is the explicitly
authorized comparison difference: Debian 6.0.1 `uac_auth` did not support the
existing SHA-256 fixture, and an earlier MD5 retry reused CSeq. Neither failed
approach is used here. Authentication/identity checks and upstream-success
gating remain mandatory. The shared inbound load trial starts after successful
registration; it does not measure equivalent Digest registration performance.

The fixture supports one synthetic account and a deliberately restricted
Contact shape, one current binding, up to 60-second registration lifetimes,
and 90-second dialog metadata. Same-Call-ID CSeq history covers the current
registration series, not persistent arbitrary registration histories. It has
no durable registrar, WSS, RTP/media, arbitrary dialing, transfer, re-INVITE,
push parking, sibling forking, subscription relay or production rate policy.
Unsupported requests fail closed. This is neither full ASBC parity nor
production readiness. WS next hops explicitly pin an existing native TCP
connection using tcpops; this profile does not implement Outbound/Path or NAT
Contact aliasing. Kamailio's generic warning about absent nathelper/outbound
therefore remains visible in optional failure diagnostics.

## Verified evidence (2026-12-27)

| Area | Source completion for this slice | Acceptance |
| --- | ---: | ---: |
| Pinned image, isolated fixture and context | 100% | 100% |
| Identity, connection ownership and success-gated binding | 100% | 100% |
| Allowed/denied routing and inbound/outbound dialog slice | 100% | 100% |
| Total assigned slice | 100% | 100% |

These percentages describe only the restricted slice above, not KSIP or ASBC
feature completion. Review/integration and broader acceptance belong to the
orchestrator. No common files, STATUS.md, blueprint or ADR paths are modified
by this owned-directory task; the comparison difference above is supplied
for integration into the orchestrator's ADR/evidence ledger.

- `build.ps1`: exit 0; actual Linux Docker build with `--network none`.
- `run.ps1`: 14 tests passed, exit 0, including real WS/HTTP/UDP traffic:
  invalid/missing/duplicate tokens, identity and target denials, flow ownership,
  exact trusted UDP peer, pending/rejected upstream REGISTER, expiration and
  removal, stale CSeq, out-of-order registration responses, disconnected flow,
  forged dialog flow/tags, outbound 100 dialog, both inbound BYE directions,
  CANCEL/487/negative ACK, live worker-tree PID and context cleanup.
- Shared driver in the orchestrator's `ksip:bench-access-reference` image,
  with the same mounts and `--network none`:
  `python3 -Bu /access/load.py kamailio 30 5`, exit 0. 30 successful calls,
  zero failed calls; 30 INVITEs, 30 ACKs and 30 BYEs delivered to WS;
  `clean=true`. This focused smoke run took 6.233 seconds and sampled the
  complete Kamailio tree at 24.64 MiB peak PSS. Its SIPp RTT p95 was 0 ms at
  the driver's measurement resolution; do not interpret it as zero latency
  or a capacity result. Repeated matched trials and broader interop remain
  the common driver's responsibility.
