# TCP/mTLS callers with a real UDP Asterisk backend

This isolated lab runs the non-root release server image, an existing compiled
`artifacts/proxy.wasm`, pinned Asterisk 20.22.0 and the `ksip-dev:0.2.2` Python
runner. It publishes no host ports and uses only its dedicated internal network.
Build the server and proxy component using the repository's Linux Docker/Forge
workflow before running this lab. Override `KSIP_IMAGE` to select a reviewed
release candidate; the default is `ksip:lab`.

From the repository root, in Linux Docker:

```sh
sh lab/stream-asterisk/run.sh
```

Equivalent commands when collecting evidence manually:

```sh
mkdir -p artifacts/stream-asterisk
docker compose -p ksip-stream-asterisk -f lab/stream-asterisk/compose.yml up -d --wait asterisk ksip ksip-tls capture
docker compose -p ksip-stream-asterisk -f lab/stream-asterisk/compose.yml exec -T asterisk asterisk -rx 'pjsip show endpoint ksip' > artifacts/stream-asterisk/endpoint.log
docker compose -p ksip-stream-asterisk -f lab/stream-asterisk/compose.yml run --rm --no-deps probe
docker compose -p ksip-stream-asterisk -f lab/stream-asterisk/compose.yml logs --no-color > artifacts/stream-asterisk/containers.log
docker compose -p ksip-stream-asterisk -f lab/stream-asterisk/compose.yml down --volumes --remove-orphans
```

Do not rerun certificate initialization while KSIP is running. It generates
throwaway synthetic authorities and identities in disposable named volumes.
The lab reuses `lab/stream/certgen.sh` and `lab/asterisk/rtp.conf`.

The runner binds the exact trusted caller source `172.29.104.20:5070` and verifies
real OPTIONS readiness on TCP and mTLS. Independent KSIP instances at `.10` (TCP)
and `.12` (mTLS) keep the native trusted endpoint leases separate. One persistent
connection per transport carries readiness and both dialogs; neither reconnects
between calls. The runner also verifies Asterisk's version and
channel state through its internal, IP-restricted AMI reporting actions. AMI
credentials are synthetic and grant reporting only. The shell runner separately
records the real endpoint configuration through `docker compose exec`; the
checked-in endpoint requires `rewrite_contact=no`.

Four dialogs cover TCP and mTLS, each with backend-initiated and caller-initiated
BYE. The backend uses ordinary Asterisk Answer/Echo and an eight-second absolute
timeout. The caller derives its remote target and complete route set from the
received final response. It requires these two ordered Record-Route entries:

```text
<sip:172.29.104.10:5060;transport=udp;lr>
<sip:172.29.104.10:5060;transport=tcp;lr>     # TCP caller

<sip:172.29.104.12:5060;transport=udp;lr>
<sips:172.29.104.12:5061;transport=tcp;lr>    # mTLS caller
```

The assertions require provisional ringing, a successful dialog, a matching ACK,
three distinct real PCMU RTP echo payloads and matched BYE/200. Backend BYE must
arrive on the original caller stream after a six-second signaling idle gap. The
caller never creates a replacement connection or contacts Asterisk's SIP socket
directly. Asterisk preserves Contact and must use the Record-Route it received.
The caller never fabricates a Route when the proxy omits or changes its route set.

A bounded AF_PACKET sidecar captures UDP SIP in Asterisk's network namespace;
the runner checks one logical INVITE branch, both Record-Route entries, ACK URI,
tags and CSeq, absence of final retransmissions after ACK, actual backend BYE
Route headers, response ordering and no local Route leaking to either endpoint.
The runner queries Asterisk after every dialog and fails on orphan channels.

Evidence under `artifacts/stream-asterisk/` includes packet capture, per-dialog
caller messages, media/route results, AMI channel snapshots, JSON and JUnit
results, and container logs. Full success has seven checks. A failed dialog stops
later dialog execution and returns nonzero. The eight-second timeout is bounded
lab behavior, not a production session timer implementation. This lab covers one
backend, one caller flow at a time, direct PCMU echo and TCP/mTLS signaling; it
does not establish RTPengine, two-backend routing, WebSocket or production readiness.
