# Retrying an initial INVITE on a second peer

A primary peer can send a failure after accepting an INVITE for processing.
This test observes both UDP sockets and the caller. It checks whether the
router acknowledges the failure, starts a single new branch when permitted
and keeps subsequent ACK and BYE on the winning peer.

## Reproduce

Use PowerShell 7 and Linux Docker from the repository root. The first three
commands prepare the components, Kamailio and the SIPp base image. Skip
them if the [access build prerequisites](../access/README.md#build) and
benchmark components are already available.

```powershell
./benchmarks/asbc/build.ps1
docker build -t ksip-homer-sipp:3.7.3 -f lab/prack-sipp/Dockerfile .
./benchmarks/asbc/access/kamailio/build.ps1
./benchmarks/asbc/serial/run.ps1 -BuildHost
```

For one target after building, run
`./benchmarks/asbc/serial/run.ps1 -Targets rust`. The driver uses
`--network none`. Each native target waits about 32 seconds for the last
case. All three use the [unchanged UDP policies](../README.md#udp-trunk-scenario)
with the same restricted `csharp-proxy` host profile. The lab maps their
logical destination to a serial group and rewrites the wire target to
`sip:100@pbx.lab.invalid`. The [host configuration](native.py) fixes both
physical peers. The [reference](kamailio.cfg) uses Kamailio TM.

## Observations

On 2026-12-27 Kamailio, KSIP Rust, KSIP Go and KSIP C# each passed eight
cases with exit 0. The first seven use the same [wire assertions](check.py).
Each local-timeout check uses the timer of its own implementation.

| Input | Expected behavior |
| --- | --- |
| Primary 408, 500 or 503 | ACK the failure. Use a different Via branch for the backup. ACK duplicate and late primary failures without another branch. Deliver the backup 200 and route ACK and BYE to the backup. |
| Primary 403 or 486 | Return that final status. No backup traffic. |
| Primary 503 and backup 486 | ACK both failures. Return 486. |
| CANCEL after 180 | Cancel the primary, acknowledge its 487 and keep the backup idle. |
| No primary response | Return local 408. The backup socket stays idle through timeout. KSIP also retransmits the original INVITE with the same branch. |

The [retry decision](../../../docs/adr/serial-failure-retry.md) is opt-in.
No-packet assertions have finite observation windows. These are synthetic
signaling checks with no media. For health-based selection before an INVITE,
see the [two-Asterisk trial](../dispatch/README.md). For throughput, use
the separate [capacity study](../capacity/README.md).
