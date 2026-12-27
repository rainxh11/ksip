# Isolated ASBC subset benchmark

This compares one stateful UDP call path and two denial paths on Kamailio and
KSIP with Rust, Go and C# components. All addresses and identities are synthetic.
The private reference informed the selection of trusted ingress, denial,
transactional forwarding and in-dialog routing; its configuration is not a
benchmark input and is not copied into the build context.

Each run starts one proxy, one Asterisk upstream, a SIPp caller, an untrusted
sender and an upstream packet observer on an internal Docker network. The
trusted caller offers `INVITE sip:100@sip.lab.invalid`; the proxy forwards it
to the single upstream and keeps the ACK and BYE on its route. A second INVITE
from that caller to user 999 must return 403. An INVITE from a different source
must be silently dropped. The observer requires exactly one upstream INVITE,
ACK and BYE per completed call and no denied INVITEs. SIPp requires 200 to the
INVITE and BYE, and zero failed calls. These checks do not establish equivalent
behavior outside this specific traffic.

The fixtures intentionally differ internally: KSIP's component proposes a
logical upstream URI which the native host authorizes and maps; Kamailio uses
a fixed destination. C# runs under the host's `csharp-proxy` profile; the same
profile and native server settings are used for the other two guests. The
benchmark does not exercise registration, authentication, external services,
multiple upstreams, failover, forking, cancellation races, retransmission
deduplication, WebSocket, media, transfers or production security. The packet
observer counts request lines, not correlated full transaction traces.

From the repository root, in PowerShell with Linux Docker:

```powershell
./benchmarks/asbc/build.ps1
./benchmarks/asbc/kamailio/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/rust/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/go/run.ps1 -Calls 30 -Rate 5
./benchmarks/asbc/csharp/run.ps1 -Calls 30 -Rate 5
```

Runs are sequential: the fixed project and subnet deliberately prevent
overlapping benchmark runs. The build uses the project's pinned Dockerfiles,
Forge for Rust, isolated temporary targets for guest builds, and the shared
`ksip-cache`. The C# adapter is built at its pinned commit and removed after
component generation. Component files, Docker statistics, synthetic logs and
results stay in ignored `results/`. The runner tears down its own Compose
project on success or failure. It does not remove other projects' resources.
The build needs network access for pinned tool and dependency downloads.

The reported request rate is **three times the number of completed calls
divided by the wall time of the SIPp process**, including startup and drain.
It is an estimate for the INVITE, ACK and BYE request mix; ACK has no success
response. Docker stats reports container memory usage, sampled periodically,
not process RSS or an observed true peak. Samples include the denial and call
checks. A single low-rate run is not a capacity test; no warmup, rate sweep,
latency distribution or repeated samples are included.

## Recorded run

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
