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
```

Each target gets a fresh Compose project. The gateway shares the edge
network namespace. Its first SIP transport binds to loopback, its second
uses the trunk's trusted source address. The trunk DNS alias exists only
on the internal network. PostgreSQL has a Unix socket and no TCP listener.
The runner removes its containers, socket volume and network on exit.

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
The WS peer is a synthetic SIP client using plain RTP. This trial does
not exercise browser ICE, DTLS-SRTP, NAT traversal, phone push, multi-tenant
dispatch or gateway failover. Use the [capacity study](../../capacity/README.md)
for sustained load measurements on the separate UDP path.
