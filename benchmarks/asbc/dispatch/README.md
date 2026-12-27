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

On 2026-12-27 the three-target command exited 0. Each target completed
seven dialogs with the expected Asterisk address in SDP, a transmitted
ACK and a 200 response to BYE.

| Step | Expected result |
| --- | --- |
| Select A and keep the call open | A answers |
| Drain A and place another call | B answers, both existing calls can end cleanly |
| Resume A and drain B | A answers again |
| Stop A with B available | Health checks move the next call to B |
| Restart A | Repeat the first three calls, including the drain during a live dialog |

The [Kamailio comparison](../dispatch-reference/README.md) uses the same
two upstream roles and five dialogs. It marks a member inactive to exercise
selection. The two implementations use different probes and control
interfaces. These are functional checks of new-call selection and dialog
pinning. They do not measure media, downstream ACK receipt or retry of an
INVITE already sent to a failing member.
