# Media through Asterisk and RTPengine

Use this test to check that a successful SIP dialog carries audio and that
failed calls release their relay resources. It runs each target separately
on the internal Docker subnet `172.29.92.0/24`. No host ports are published.
For a registered caller, follow the [WebSocket to trunk audio trial](bridge/README.md)
after building these images.

```text
SIPp or PCMU client ── SIP ──▶ router ── SIP ──▶ Asterisk Echo()
                                 │
                            NG control
                                 ▼
       PCMU client ◀── RTP ── RTPengine ◀── RTP ──▶ Asterisk
```

## Run

Use Linux amd64 Docker and PowerShell 7 from the repository root. The
[base build](../README.md) supplies the three restricted policy components,
the Kamailio image and SIPp. Rebuild the native server after source changes.

```powershell
./benchmarks/asbc/build.ps1
./benchmarks/asbc/access/build.ps1 -OnlyHost
./benchmarks/asbc/media/run.ps1 -Build
```

The last command builds the pinned RTPengine and Asterisk fixtures.
Repeat with `./benchmarks/asbc/media/run.ps1 -Targets rust,go` to select
specific targets. Reserve the subnet for one run at a time. Allow about
45 seconds per target. The runner stops on failure and tears down its
own Compose project. The probe uses tmpfs for synthetic SIPp logs.

## What passes

All SDKs use [the same server configuration](server.toml) with the
[restricted UDP media profile](../../../docs/adr/csharp.md#fixed-udp-media-policy).
The host validates the route and controls the relay. The [Kamailio
reference](kamailio/README.md) uses the same authorized user, upstream,
media relay, caller and SIPp scenarios.

| Exercise | Required observation |
| --- | --- |
| Readiness | Local OPTIONS 200 and RTPengine NG pong |
| Answer | SIPp observes a final 200, sends ACK and BYE, receives BYE 200 and the relay no longer recognizes the call |
| Duplicate INVITE | Replaying the request preserves the To tag and SDP |
| PCMU | The answer selects the relay's address and allowed port. The client receives matching RTP payloads from that endpoint |
| Existing call | An SDP re-INVITE and UPDATE each return 488. New payloads echo through the original relay after each rejection |
| Busy | Asterisk returns 486 and SIPp sends the negative ACK |
| Cancel | After 180, SIPp sends CANCEL, receives 200 then 487 and ACKs the failed INVITE |
| Failure cleanup | Both unsuccessful calls remain queryable after the final response. Polling must find them absent roughly 32 seconds later |

The [test driver](test.py) uses the [existing media probe](../../../lab/media/probe.py).
The [test dialplan](extensions.conf) chooses busy or ringing using synthetic
caller IDs 701 and 702. The destination stays 100, so the benchmark policies
never have to allow other destinations. Asterisk disables direct media.

## Recorded run

The 2026-12-27 run passed all seven checks per target, 28 in total.
Kamailio and KSIP with C#, Rust and Go each completed a SIPp answer and a
PCMU echo dialog. On all four targets the busy and cancelled calls were
absent at the 32.2-second poll measured from the end of each SIPp run.
This is a polling observation, with 250 ms between checks.

The checks cover fixed-upstream UDP signaling and a synthetic PCMU echo.
They do not measure audio quality, NAT traversal, SRTP, high-load capacity,
successful renegotiation or media on the [registered browser path](../access/README.md).
The [separate capture lab](../../../lab/media/README.md) checks packet counts
and refresh isolation. This comparison does not run its capture sidecars.
