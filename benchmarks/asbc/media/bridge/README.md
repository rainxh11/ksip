# From a registered WebSocket to an audio echo

This trial connects the [directory](../../access/directory/README.md) and
[trunk media](../README.md) tests. Choose the same router family at both
hops. For KSIP, build a WebSocket access policy and a UDP trunk policy
with the same SDK. Each runs in its own native host.

```text
SIP over WS            UDP                      UDP             UDP
Test client ──▶ access router ──▶ Asterisk gateway ──▶ trunk router ──▶ Asterisk Echo()
                                   │                       │                │
                                   │                  NG commands           │
PCMU client ◀──────────────────────┴────── RTP ──────▶ RTPengine ◀── RTP ───┘
```

## Run

Use PowerShell 7 and Linux amd64 Docker from the repository root. Complete
the [access build](../../access/README.md#build) and the
[media build](../README.md#run) first. Reserve the internal Docker subnet
`172.29.92.0/24` for one trial at a time.

```powershell
./benchmarks/asbc/media/bridge/run.ps1
./benchmarks/asbc/media/bridge/run.ps1 -Targets go,csharp

# For Chromium media, build the pinned Playwright fixture once.
docker build -f lab/browser/app/Dockerfile -t ksip-browser-probe:latest .
./benchmarks/asbc/media/bridge/run.ps1 -WebRTC
```

Each target gets a fresh Compose project. The gateway shares the edge
network namespace. Its first SIP transport binds to loopback, its second
uses the trunk's trusted source address. The trunk DNS alias exists only
on the internal network. PostgreSQL has a Unix socket and no TCP listener.
The runner removes its containers, socket volume and network on exit.

## Two tenants on one trunk

```powershell
./benchmarks/asbc/media/bridge/run.ps1 -Integrated
```

The [two-tenant scenario](../../access/directory/README.md#two-tenants-and-offline-wake)
runs first, including a cancelled wake, a successful resume, notifier
failover and 30 SIPp calls. SIPp releases the trusted upstream port and the
Asterisk gateway binds it. The replacement client and the second tenant
each call extension 100 in turn. Both must receive two distinct PCMU payloads
back through the trunk and RTPengine. The test checks the masked Contact,
the other tenant's idle socket, BYE confirmation and zero remaining relay
sessions after each call. The two browser media variants below use a single
client and run separately.

On 2026-12-27 the four-target run passed 120 inbound SIPp dialogs and
eight audio calls. All eight calls returned both test payloads and released
the relay. This is a functional check. The SIPp calls and the audio calls
run sequentially.

## What to check

1. The synthetic registrar challenges a REGISTER and checks the response
   against a fresh PostgreSQL credential. A local authenticated command
   must deliver one `check-sync` event to that registration. The browser
   replies before the feature test. The event service drops the first
   authenticated SUBSCRIBE, checks the retransmission and sends a NOTIFY.
   The [notifier failover cases](../../access/directory/README.md#combined-signaling-trial)
   then run on that registration. A mismatched event and two forbidden
   call destinations stay blocked.
2. After a synthetic outbound dialog, SIPp takes over the registrar port
   and makes 30 inbound calls at 10 calls/s. Every INVITE, ACK and BYE
   must arrive once without the upstream Via or branch. The reported PSS
   and requests/s cover this access phase alone.
3. SIPp releases the port. Asterisk takes it over while the router, the
   WebSocket and its confirmed registration stay live. A new call to 100
   must reach the gateway, create a distinct trunk dialog and allocate
   exactly one session on the otherwise empty RTPengine instance.
4. The caller must receive two different random 160-byte PCMU payloads
   back from the negotiated gateway port. RTPengine must count at least
   four RTP packets. After BYE and its 200, the relay must report the
   trunk Call-ID as unknown and its session list must be empty.

## Results

On 2026-12-27 the first two Kamailio attempts failed at the audio
INVITE. The second reported SIP 500. An unchanged retry passed, so
the underlying cause remains uncertain. The runner now checks for
an RTPengine NG pong before starting the router and waits for the
gateway dialplan as well as its SIP transport. With these checks
the four-target run passed 70 assertions, including the operator
event and all four audio calls. Three more Kamailio runs with fresh
containers passed 48 checks in total. Each returned both audio payloads
and released the relay after BYE.

Peak proportional set size (PSS)
covers only the access router process tree during the 30 inbound calls.
The audio call follows those measurements. Each trial has one sample
of the workload, so small rate differences have little significance.

| Router family at both hops | Inbound calls | WS requests/s | Peak access PSS (MiB) | Echo and cleanup |
| --- | ---: | ---: | ---: | --- |
| Kamailio | 30/30 | 27.90 | 27.19 | Passed |
| KSIP Rust | 30/30 | 27.82 | 18.93 | Passed |
| KSIP Go | 30/30 | 27.77 | 18.88 | Passed |
| KSIP C# | 30/30 | 27.50 | 30.21 | Passed |

There are two Asterisk processes. The gateway originates the second leg
and anchors the caller's RTP. The far end answers and echoes it. The
gateway offers PCMU only with telephone-event disabled for this profile.
The default WS peer is a synthetic SIP client using plain RTP. Use the
[capacity study](../../capacity/README.md) for sustained load measurements
on the separate UDP path.

## Chromium media

With `-WebRTC`, the same registered WebSocket carries Chromium's SDP.
The Python client handles SIP. Chromium owns the audio track, ICE agent,
DTLS handshake and SRTP on the browser leg. A short-lived TCP channel
on the internal network exchanges session descriptions with the driver.
It carries sensitive ICE parameters in memory. Never publish its port.

The Asterisk gateway terminates DTLS-SRTP. The trunk continues to use
PCMU over ordinary RTP through RTPengine. The browser must select the
gateway's media address, report a connected DTLS transport and an SRTP
cipher, and receive increasing packet and decoded sample counts. After
the first audio measurement, the browser silences the local tone and
then restores it. Each transition must produce three consecutive remote
energy measurements in the expected range while packet counters rise.

The first runs exposed two setup problems. Chromium needed permission
for a fake microphone to gather candidates without a default route.
Asterisk also needed its media socket bound to the interface advertised
in SDP. The direct four-target run on 2026-12-27 passed all 120
inbound SIPp calls and four encrypted calls with mute, resume and BYE.
The counts below are the browser's first passing audio sample, taken
before the mute test.

| Router | Packets sent | Packets received | Decoded samples |
| --- | ---: | ---: | ---: |
| Kamailio | 21 | 21 | 3,440 |
| KSIP Rust | 21 | 21 | 3,200 |
| KSIP Go | 20 | 20 | 3,200 |
| KSIP C# | 20 | 20 | 3,120 |

## Translated media

Reserve a second Docker subnet, `172.29.94.0/24`, and use Docker Compose
with support for `!override`. The trial used Compose 5.8.1. Use the same
Playwright image as the direct Chromium run.

```powershell
./benchmarks/asbc/media/bridge/run.ps1 -Translated
```

Chromium and the gateway now have disjoint internal networks. The
[mapper](mapper.py) has an interface on each network and no default
route. It answers a local STUN Binding request with the external tuple
reserved for this call. The browser must announce that server-reflexive
candidate and its original host candidate. The driver sends the offer
unchanged through the registered WebSocket. On the return path, the
mapper advertises the PBX at a fixed inside address and port. It forwards
datagrams between two connected UDP sockets pinned to the browser and
gateway. It checks packet classes in both directions. Chromium checks the
selected peer, encryption, decoded audio and mute transitions.

An initial host-only offer reached ICE connectivity on the browser but
DTLS stalled. With STUN discovery enabled, both peers can check the
mapped path. This models one fixed mapping in user space. No public STUN
or TURN service is contacted. The trial does not cover arbitrary NAT
policies, port rebinding or mobility. Asterisk terminates encryption.
RTPengine handles the plain RTP trunk leg.

On 2026-12-27 all four translated trials completed the 30 inbound calls
and an encrypted call each. The mapper observed five ICE packets and two
DTLS packets each way on every run. It counted 68 media packets in each
direction for Kamailio and Rust, 67 for Go and 66 for C#. The browser
verified audio, mute and resume in all four calls. A fresh direct Rust
call also passed after the translated runs.

## RTPengine as the browser endpoint

Use `-RelayWebRTC` to move ICE and DTLS-SRTP to RTPengine. This requires
the [fixed media profile](../../../../docs/adr/fixed-browser-clock-profile.md)
in the current host image and the same Playwright image as above.

```powershell
./benchmarks/asbc/access/build.ps1 -OnlyHost
./benchmarks/asbc/media/bridge/run.ps1 -RelayWebRTC
```

```text
SIP    registered WS → access router → signaling fixture → trunk router → Asterisk
Media  Chromium      ←────── DTLS-SRTP ──────→ RTPengine ←── PCMU/RTP ──→ Echo()
```

The [fixture](trunk.py) replaces the gateway PBX for one call. It accepts
the expected Call-ID and offer on loopback, originates a separate UDP
dialog to user 100 on the fixed trunk and passes the answer back to the
registered caller. It has no media socket. Chromium must select an ICE
candidate at the relay address in ports 30000–30100. The driver checks
the relay's session against the second Call-ID and waits for its removal
after both BYEs. The two profiles exercise different paths. This one
requires a directly reachable browser and cannot be combined with
`-Translated`.

On 2026-12-27 all four targets passed, including 120 inbound calls before
the four encrypted calls. Each browser received the tone, silence and
restored tone. The first accepted audio measurements were as follows.

| Router | Sent | Received | Decoded samples |
| --- | ---: | ---: | ---: |
| Kamailio | 21 | 21 | 2,960 |
| KSIP Rust | 21 | 21 | 3,120 |
| KSIP Go | 20 | 20 | 2,960 |
| KSIP C# | 20 | 20 | 2,960 |

The test checks the two proxy roles on a fixed route. The signaling
fixture has no general routing or retry logic. This is a single call
per fresh project and gives no estimate of encrypted call capacity.
