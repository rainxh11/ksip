# Optional ASBC transaction comparison

This is a functional profile, separate from the baseline and its throughput
measurements. It uses the existing real Kamailio and KSIP proxy images and the
existing Rust, Go and C# Wasm components. The isolated upstream is Asterisk;
SIPp supplies one synthetic call per scenario. No private configuration,
identities or services are included. The fixed lab subnet prevents concurrent
runs with the baseline. Every invocation uses a unique Compose project and
removes only that project. Existing images and components are retained.

From the repository root, after `benchmarks/asbc/build.ps1` has completed:

```powershell
foreach ($target in @('kamailio','rust','go','csharp')) {
    ./benchmarks/asbc/extended.ps1 -Target $target -RunId example
}
```

Choose a fresh run ID. Logs and the observer's synthetic Call-IDs and branch
IDs remain in ignored `results/functional/`. The observer sees packets from the
proxy to Asterisk and groups them by Call-ID. For each scenario it checks that
at least one INVITE arrived on exactly one branch and an ACK arrived; for
CANCEL it checks that the CANCEL shares the INVITE branch. SIPp checks the
responses. The cancel case deliberately repeats the identical INVITE after
180, then sends CANCEL, expects 200 and 487 and ACKs the failure. The busy
case expects 486 and sends the non-2xx ACK. The single observed branch does not
prove retransmission behavior under loss, all timer races, no duplicate
application execution, or absence of observer packet loss. The observer does
not examine response packets or certify ordering beyond SIPp's sequence.
Asterisk's dialplan controls busy versus ringing by a synthetic header; it is
not an authorization input.

## Sanitized coverage and gaps

The table describes the UDP and Asterisk profiles only. The separate
[WebSocket access suite](../access/README.md) exercises token introspection,
upstream-confirmed registration, dialog ownership, transfer, push and fork
races. Its four-way performance comparison covers one registered endpoint.

| Reference behavior family | Comparison coverage | Limit |
|---|---|---|
| Trusted ingress, allowed call and dialog teardown | Existing baseline: allow user 100, deny 101 and 999, drop untrusted sender; INVITE/ACK/BYE observed | One synthetic source and upstream; baseline counts packets rather than correlated dialogs. |
| Stateful negative responses and CANCEL | This profile: upstream busy, INVITE retransmission after ringing, CANCEL and non-2xx ACK | One call each, no early/late CANCEL races or failure recovery. Guest chooses initial route; native transaction engine handles subsequent events. |
| Authorization, domain, source and trunk policy | Existing fixed allowlist and exact URI checks only | No token validation, configurable trunk identity or tenant policy; untrusted sender is not a complete security assessment. |
| Header trust boundaries and sanitization | Not tested | The current benchmark host configuration sets `allow_edits = false`; the benchmark guest interface does not receive or edit the necessary trusted headers in this profile. Do not infer sanitization. |
| Registration, location and upstream confirmation | Not tested | Requires registration and authentication policies, storage and upstream lifecycle fixtures beyond this profile. |
| Mobile push, event/presence, subscriptions | Not tested | Requires external services, state/callback and event-specific routing; no synthetic substitute is claimed as a port. |
| Dispatcher, multiple trunks, failure routes, fork | Not tested | Single fixed upstream and fixed guest route; no alternate target or failure-policy matrix. |
| NAT/media, topology hiding, WebSocket, transfers | Not tested | No RTPengine lifecycle, browser clients, topology primitives or transfer scenarios in this profile. |
| Upstream call state and teardown | Busy and cancelled early transaction only; successful dialog in baseline | No generalized call-state or full reference routing port; no media or cross-dialog affinity checks. |

The narrow policy denies all initial destinations except the exact synthetic
100 URI. More reference routing cannot be enabled by adding scenarios alone:
other destinations require coordinated guest policy and host authorization,
while capability and full lifecycle cases require other interfaces and lab
services. This profile makes no production-readiness or parity claim.

## Recorded functional run

On 2026-12-27, the command above with `-RunId functional3` exited 0
for each target in Linux Docker. Each passed one busy call and one
retransmission/CANCEL call: 8/8 SIPp scenarios and 8/8 correlated upstream
branch/ACK checks; all four CANCEL checks saw the INVITE branch. No performance
load was run. `results/functional/functional3/` contains the ignored synthetic
logs. An initial harness trial failed because it used a fixed Call-ID that did
not match SIPp's call correlation and an invalid optional-receive sequence;
the scenarios were corrected before the successful runs.

The existing build recorded server/SDK source commit
`ad179fd5158bb16273b5210ceb9937ab822d3e6f`. This functional run reused the
existing artifacts and did not rebuild them. The runtime image ID was
`sha256:55a23a57f3f199f4cd5c3ac302ee373eb2a25a9618326d366bf3a7d20c44fb4c`;
the Kamailio image ID was
`sha256:d1c9764e82a7beda6c89f7ada463b16faef0f4bc1e9b9305ed91bdadcd76a150`.
The three component SHA-256 digests were:

| Component | SHA-256 |
|---|---|
| Rust | `fc9198669b6e187149b2105a06668cbb8c6cd727f56821916ae8f040a105ca9c` |
| Go | `940e6a3ac3765011a7d273c52d82a5ecb86aff181a8921455a636616b71c2865` |
| C# | `3dbe1f2cfde01d2618ec51636ba603fe5299854851a37f712b971d3a970b4c2a` |

These are bounded functional observations, not acceptance of the entire
reference configuration. No new build, full regression suite, or live external
interop was performed in this task.
