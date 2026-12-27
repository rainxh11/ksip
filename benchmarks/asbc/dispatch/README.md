# Two-upstream SIP routing

This test reuses the [UDP policies](../README.md) and the
[two-Asterisk lab](../../../lab/dispatch-asterisk/README.md).
A trusted caller dials the synthetic user 100. Each Wasm component proposes
the same logical destination. KSIP validates that decision, checks the
configured DNS pins and selects a healthy member. The guest cannot open a
network socket or operate the dispatcher.

Run from the repository root with PowerShell 7, Linux Docker and a free
`172.29.95.0/24` subnet. The first command prepares the UDP components.
Skip it when those artifacts are already present.

```powershell
./benchmarks/asbc/build.ps1
./benchmarks/asbc/dispatch/run.ps1 -Build
./benchmarks/asbc/dispatch/run.ps1 -Targets csharp
```

`-Build` builds the KSIP release image with `dns-pin`. The runner mounts
each component and a generated configuration read-only. Rust and Go use
the strict profile. The [C# dispatcher profile](../../../docs/adr/csharp.md#pinned-dispatcher)
adds clock support for .NET startup. Each target gets its own internal
network and temporary operator volume. Docker Compose removes both after
the run. Effective configs remain under ignored `results/dispatch-*`.

## What passed

On 2026-12-27 the three-target command exited 0. Each SDK completed
11 dialogs with the expected Asterisk IP in SDP, sent ACK and received
200 to BYE. The probe also checked ten denied or ignored consultations
per SDK.

| Step | Expected result |
| --- | --- |
| Select A and keep the call open | A answers |
| Drain A and place another call | B answers, both existing calls can end cleanly |
| Resume A and drain B | A answers again |
| Hold original calls on both peers and resume both | Consultations to B and A return to their respective original PBXs |
| Stop A with B available | Health checks move the next call to B |
| Restart A | Repeat the first three calls, including the drain during a live dialog |

## Consultation affinity

The runner enables [consultation affinity](../../../docs/adr/consultation-affinity.md)
in its generated dispatcher table. A new INVITE carries one
`X-Consultation-Of` header with the original Call-ID. The new INVITE
has its own Call-ID. Asterisk hangs up before answering if a nonempty
marker reaches it. A successful consultation must reach the original
peer even when both peers accept ordinary calls.

| Probe | Expected response |
| --- | --- |
| Unknown Call-ID, wrong caller, foreign domain or original after BYE | 481 |
| Repeated, malformed or empty header | 400 |
| User 101 with a valid marker | 403 |
| Original member drained while the other is available | 503 |
| Different source port | No reply during the 750 ms observation |

The [Kamailio comparison](../dispatch-reference/README.md) gives A
priority and marks a member inactive to approximate draining. The probe
observed an ordinary call to A and a consultation to B after reactivating A.
Its wrong-port check expects 403. KSIP silently drops untrusted requests.
Neither probe confirms downstream ACK receipt, audio, a completed REFER
or retry of an INVITE already sent to a failing member.
