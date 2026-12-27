# Isolated ASBC subset benchmark

| Question | Experiment |
| --- | --- |
| Can each router complete or deny the same calls? | [Asterisk and packet counts](#isolated-asbc-subset-benchmark) below |
| What happens after ringing or an upstream error? | [Busy, retransmission and CANCEL](extended/README.md) |
| How does an authenticated WebSocket endpoint receive calls? | [Registration, dialog and fork tests](access/README.md) |
| Can registered UDP phones follow presence and busy lamp events? | [SDK fixtures](desk/README.md) and [Kamailio comparison](desk-reference/README.md) |
| What happens when an upstream drains or stops? | [Two Asterisk targets](dispatch/README.md) and [Kamailio comparison](dispatch-reference/README.md) |
| How many answered calls can it sustain? | [SIPp capacity sweep](capacity/README.md) |
| Where are instructions spent? | [Callgrind and flamegraphs](profiling/README.md) |

This compares one stateful UDP call path and three denial paths on Kamailio and
KSIP with Rust, Go and C# components. All addresses and identities are synthetic.
The lab exercises trusted ingress, denial, transactional forwarding and
in-dialog routing; external configurations are not benchmark inputs.

Each run starts one proxy, one Asterisk upstream, a SIPp caller, an untrusted
sender and an upstream packet observer on an internal Docker network. The
trusted caller offers `INVITE sip:100@sip.lab.invalid`; the proxy forwards it
to the single upstream and keeps the ACK and BYE on its route. INVITEs
from that caller to users 999 and 101 must return 403. An INVITE from a
different source
must be silently dropped. The observer requires exactly one upstream INVITE,
ACK and BYE per completed call and no denied INVITEs. SIPp requires 200 to the
INVITE and BYE, and zero failed calls. These checks do not establish equivalent
behavior outside this specific traffic.

The benchmark-specific Rust, Go and C# policies allow only the exact initial
INVITE to user 100 and deny other initial requests, apart from health OPTIONS.
Native ingress and dialog handling are separate from the guest policies. The
fixtures differ internally: KSIP's component proposes a
logical upstream URI which the native host authorizes and maps; Kamailio uses
a fixed destination. C# runs under the host's `csharp-proxy` profile; the same
profile and native server settings are used for the other two guests. The
benchmark does not exercise registration, authentication, external services,
NAT, push, presence, dynamic dispatcher selection, multiple upstreams,
failover, forking, cancellation races, retransmission
deduplication, WebSocket, media, transfers or production security. The packet
observer counts request lines, not correlated full transaction traces.

From the repository root, in PowerShell with Linux Docker:

```powershell
./benchmarks/asbc/build.ps1
./benchmarks/asbc/kamailio/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/rust/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/go/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/csharp/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/sweep.ps1 -Calls 30 -Rates 5,10,20 -Trials 2 -RunId example
```

Runs are sequential: the fixed project and subnet deliberately prevent
overlapping benchmark runs. The build archives the selected commit (HEAD by
default) as its server and SDK source, overlays the benchmark policy sources,
and uses the project's pinned Dockerfiles. Pass `-SourceCommit <commit>` to
select another commit. It records the resolved commit in `results/build/`.
The build uses
Forge for Rust, isolated temporary targets for guest builds, and the shared
`ksip-cache`. The C# adapter is built at its pinned commit and removed after
component generation. Component files, Docker statistics, synthetic logs and
results stay in ignored `results/`. The runner tears down its own Compose
project on success or failure. It does not remove other projects' resources.
The build needs network access for pinned tool and dependency downloads.

The runner counts actual proxy-to-upstream UDP request packets at the Asterisk
network interface and requires exactly the offered call count for each of
INVITE, ACK and BYE. It divides their sum by SIPp process wall time, including
startup and drain. SIPp independently requires success for INVITE and BYE;
ACK has no response. Counts are packets, not correlated transactions, and
there is no capture-drop measurement. Docker stats samples CPU percentage and
container memory periodically, including the denial and call checks; neither
memory nor CPU samples establish true peaks, and memory is not process RSS.
Each trial uses a fresh proxy, so this is not a warm steady-state or soak test.
The default sweep uses two trials, rotates target order, and records separate
ignored result directories for every rate, trial and target. It refuses to
overwrite a sweep with the same ID. Runs stop on any failed assertion.

The host currently configures at most 1,024 native transactions and retains
transaction state for protocol timers (a 32-second lifetime is present in the
transaction engine). These short trials use only 30 calls per fresh server;
the tested rates do not establish maximum throughput or a safe sustained rate.

An additional `-CheckOptions` trial sends trusted OPTIONS to
`sip:health@sip.lab.invalid` and expects a local 200 without forwarding.
Kamailio passed, but KSIP Rust timed out in this proxy configuration; this is
an observed comparison failure and is excluded from the matched sweep. Run
`./benchmarks/asbc/run.ps1 -Target rust -CheckOptions -RunId options-check`
to reproduce that independent check. Its timeout is not a passing feature.
The separate `-CheckHealth` control sends the same request to
`sip:health@localhost`, the native KSIP health URI. On 2026-12-27 it returned
200 without upstream forwarding for Kamailio and each of the Rust, Go and C#
KSIP components. Each control also ran one call and the denial checks. The
control was separate from the measured sweep:

```powershell
foreach ($target in @('kamailio','rust','go','csharp')) {
    ./benchmarks/asbc/run.ps1 -Target $target -Calls 1 -Rate 5 -RunId native-health-20261227 -CheckHealth
}
```

## Recorded run

The original smoke evidence below used the previous estimated-rate runner.
On 2026-12-27, Linux Docker reported x86-64, 12 CPUs and 19.53 GiB of
memory. Each target ran once, sequentially, at an offered 5 calls/s. All four
completed 30/30 calls and both denial checks; the observer counted 30 each of
INVITE, ACK and BYE and zero denied INVITEs at the upstream. Each memory column
is the largest of three Docker stats samples, not a guaranteed peak.

| Target | Estimated completed requests/s | SIPp wall time (s) | Largest sampled container memory (MiB) |
|---|---:|---:|---:|
| Kamailio | 13.91 | 6.472 | 9.395 |
| KSIP Rust | 13.77 | 6.538 | 5.086 |
| KSIP Go | 13.89 | 6.482 | 3.457 |
| KSIP C# | 13.87 | 6.487 | 46.13 |

This offered rate constrains the result; these figures do not rank maximum
throughput. The source checkout was based on commit
`2e23166dab9bb4e62930f7fbf3bd20d2e33b29b3` and had concurrent unrelated
working-tree changes. The runtime image used was
`sha256:cf31ae0f41a898adcb7cfd0f20735d76647c895b12df5128658b20e34065d16b`.
The guest component SHA-256 values were:

| Guest | SHA-256 |
|---|---|
| Rust | `daf07d33587c183683fab7914f81e7ec4e49b8d53c9a763e35d7541e7cb289c7` |
| Go | `3707cc801d30dfac2a432da4f7a651eec2358e15fc0b8f075b12e6560cb3b6dc` |
| C# | `d25e3f7973727ef49077acde0e1a62c09aa4b8e3718163614422fb4b617cd274` |

The individual Linux image and component build commands and the four runner
commands succeeded. The consolidated `build.ps1` assembles those commands but
was not itself run end to end for this measurement. The raw synthetic outputs
are local and ignored by Git.

## Historical repeated matched sweep (generic SDK policies)

This historical run predates the benchmark-specific policies and the user 101
denial check. The generic SDK guests allowed additional lab routes, so these
results do not establish restricted-policy equivalence.

On 2026-12-27, `./benchmarks/asbc/build.ps1` completed with exit 0 in Linux
Docker, including Forge 0.2.2 builds and component generation. The KSIP
runtime image was `sha256:3ad97a5bee2d016f6ac28d1f0cee6f51ce95c148d28375117e0dbbe73f3c0dba`.
The Rust, Go and C# components had SHA-256 values
`daf07d33587c183683fab7914f81e7ec4e49b8d53c9a763e35d7541e7cb289c7`,
`3707cc801d30dfac2a432da4f7a651eec2358e15fc0b8f075b12e6560cb3b6dc`, and
`826413fd1df0a3b3429138714185eefa6c0adae9c1692f8c8f63364482b37892`.
The build included concurrent uncommitted source changes; the image digest
identifies the tested image, but a clean commit alone cannot reproduce it.

`./benchmarks/asbc/sweep.ps1 -Calls 30 -Rates 5,10,20 -Trials 2 -RunId matched20261227`
exited 0. All 24 fresh-container trials passed: 720/720 calls, 720 each of
sink-observed INVITE, ACK and BYE packets, 24 trusted denials, and 24 silent
untrusted drops. Each row below shows the minimum and maximum of two observed
request rates. CPU is the range of sampled Docker container CPU percentages;
memory is the largest sampled Docker container usage. Both sets of samples
include the denial checks, not just the timed call process. There were six,
four, and two samples per row at 5, 10, and 20 calls/s respectively, so 20 CPS
has only one sample per trial.

| Target | Offered calls/s | Sink requests/s, min–max | Sampled CPU %, min–max | Largest sampled memory MiB |
|---|---:|---:|---:|---:|
| Kamailio | 5 | 14.03–14.03 | 0.47–0.89 | 10.24 |
| KSIP Rust | 5 | 13.85–13.92 | 0.67–1.26 | 3.83 |
| KSIP Go | 5 | 13.89–13.95 | 0.70–1.16 | 3.81 |
| KSIP C# | 5 | 13.80–13.87 | 11.68–20.10 | 41.89 |
| Kamailio | 10 | 25.82–26.33 | 0.98–1.66 | 10.65 |
| KSIP Rust | 10 | 25.29–25.93 | 1.04–2.03 | 4.36 |
| KSIP Go | 10 | 25.70–25.91 | 1.08–1.78 | 4.08 |
| KSIP C# | 10 | 25.02–25.77 | 21.98–42.43 | 48.27 |
| Kamailio | 20 | 45.83–47.09 | 1.64–1.91 | 9.17 |
| KSIP Rust | 20 | 45.38–45.82 | 1.79–1.96 | 3.99 |
| KSIP Go | 20 | 45.87–46.05 | 1.88–2.08 | 4.09 |
| KSIP C# | 20 | 44.23–44.52 | 45.59–53.59 | 57.84 |

Docker reported 12 CPUs and 19.53 GiB memory. Another low-traffic lab was
present; the coordinated sustained capture load had finished before this
sweep. Startup and drain affect rates, and two short trials cannot determine
capacity, tail latency, sustained performance or production readiness. The
matched sweep does not exercise media, registration, authentication, failover,
forking or transfer; see the exclusions above.

## Restricted-policy matched sweep

On 2026-12-27 the server and SDK source were archived from commit
`ad179fd5158bb16273b5210ceb9937ab822d3e6f`; benchmark-specific policies were
then overlaid into temporary SDK copies. `build.ps1` exited 0 in Linux Docker.
The measured KSIP runtime image was
`sha256:83cc3a2fe583f746ef4a834a15511e54b530029ec75b1882ca65eb6057317703`.
The measured component SHA-256 values were:

| Guest | SHA-256 |
|---|---|
| Rust | `fc9198669b6e187149b2105a06668cbb8c6cd727f56821916ae8f040a105ca9c` |
| Go | `940e6a3ac3765011a7d273c52d82a5ecb86aff181a8921455a636616b71c2865` |
| C# | `590a2636e74641c5cdb9088aea7b9676195b60e25e3c39c576b126cfcb6359aa` |

All four targets passed a one-call smoke with `-CheckHealth`, including 101,
999 and untrusted ingress checks. The command
`./benchmarks/asbc/sweep.ps1 -Calls 30 -Rates 5,10,20 -Trials 2 -RunId restricted20261227`
then exited 0: 24 trials, 720/720 calls, 720 each of sink-observed INVITE,
ACK and BYE, 48 trusted denials and 24 untrusted drops. Each rate below is the
minimum and maximum of two sink request rates. CPU and memory are Docker
samples including the denial checks, not process RSS or guaranteed peaks.

| Target | Offered calls/s | Sink requests/s, min–max | Sampled CPU %, min–max | Largest sampled memory MiB |
|---|---:|---:|---:|---:|
| Kamailio | 5 | 13.12–14.03 | 0.26–3.17 | 11.48 |
| KSIP Rust | 5 | 13.55–13.93 | 0.43–1.36 | 3.85 |
| KSIP Go | 5 | 13.68–13.93 | 0.45–1.70 | 3.92 |
| KSIP C# | 5 | 11.55–12.18 | 17.39–91.72 | 57.47 |
| Kamailio | 10 | 24.18–25.66 | 0.27–3.18 | 11.25 |
| KSIP Rust | 10 | 25.55–25.66 | 0.57–1.70 | 3.96 |
| KSIP Go | 10 | 24.91–25.92 | 0.50–2.02 | 3.67 |
| KSIP C# | 10 | 24.84–25.56 | 9.35–81.02 | 42.33 |
| Kamailio | 20 | 46.73–47.24 | 1.18–1.22 | 10.06 |
| KSIP Rust | 20 | 46.38–46.44 | 1.05–1.21 | 3.45 |
| KSIP Go | 20 | 45.54–46.79 | 1.12–1.18 | 3.87 |
| KSIP C# | 20 | 44.15–44.16 | 27.25–32.60 | 17.60 |

A small functional lab was also running; there was no active observe-load test.
These short offered-rate-limited trials do not establish capacity, latency,
soak behavior or production readiness. An earlier preliminary Rust smoke
failed: its stale generic artifact relayed 101 and received Asterisk 486. It
was excluded, the overlay was corrected, and the final smoke and sweep used
the restricted artifact above. Raw synthetic evidence remains ignored locally.

A subsequent pinned rebuild exited 0 and reproduced the Rust and Go hashes.
The C# component hash differed (`3dbe1f2cfde01d2618ec51636ba603fe5299854851a37f712b971d3a970b4c2a`);
byte-for-byte C# build reproducibility is not established. A separate one-call
C# smoke with health, both trusted denials and untrusted ingress passed on
the rebuilt component.

### Regression check after profiling

The [capacity image](capacity/README.md#trial-data) passed the same
trusted denials and untrusted drop for each of Rust, Go and C#. Each
30-call run at 5 calls/s produced exactly 30 upstream INVITEs, 30 ACKs
and 30 BYEs. The [extended scenarios](extended/README.md) also passed
for all three components, including CANCEL on the original branch.
To repeat with a separate local build, point both scripts at its tag.

```powershell
foreach ($target in 'rust','go','csharp') {
    ./benchmarks/asbc/extended.ps1 -Target $target -RunId verify -Image ksip:benchmark-local
    ./benchmarks/asbc/run.ps1 -Target $target -RunId verify -Image ksip:benchmark-local -Rate 5 -Calls 30
}
```
