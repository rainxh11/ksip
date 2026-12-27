# Sustained answered calls

This experiment measures the [common UDP routing subset](../README.md).
Each trial creates a fresh proxy, a SIPp caller and a SIPp answering endpoint.
The caller sends SDP in the INVITE, acknowledges the 200, holds for 200 ms,
then sends BYE and expects 200. A second SIPp process counts completed
dialogs independently. The separate [functional suite](../extended/README.md)
uses Asterisk and covers busy and cancellation.

## Reproduce

Run PowerShell 7 on a machine with Linux Docker and a free `172.30.197.0/24`
subnet. The image build uses the selected committed server and SDK sources.
Start in the repository root. Choose new run names each time.

```powershell
./benchmarks/asbc/build.ps1
$runner = './benchmarks/asbc/capacity/run.ps1'
& $runner -Run short -Rates 20,100,1000 -Seconds 10
& $runner -Run reference -Targets kamailio -Rates 100,200,300,400,500 -Seconds 70
$limits = @{MaxTransactions=16384; PeerRequestRate=500; Seconds=70}
& $runner -Run configured -Targets rust,go -Rates 100,125,150,200,250,300 @limits
& $runner -Run managedCode -Targets csharp -Rates 20,30,35,40 @limits
& $runner -Run overload -Rates 10000 -Seconds 5 -MaxTransactions 16384 -PeerRequestRate 500
./benchmarks/asbc/capacity/bracket.ps1 -Run search -Steps 5 @limits
docker build --target runtime -t ksip:benchmark-capacity .
& $runner -Run retention -Targets rust,go -Image ksip:benchmark-capacity -MaxTransactions 32768 -PeerRequestRate 1000 -Rates 300,400,500,550 -Seconds 70
& $runner -Run dotnet -Targets csharp -Image ksip:benchmark-capacity -MaxTransactions 32768 -PeerRequestRate 1000 -Rates 25,30,35,45,55 -Seconds 70
./benchmarks/asbc/capacity/bracket.ps1 -Run managedBound -Targets csharp -Image ksip:benchmark-capacity -MaxTransactions 32768 -PeerRequestRate 1000 -Seconds 70 -StartRate 50 -Steps 2
& $runner -Run largerPool -Targets kamailio -KamailioSharedMiB 256 -Rates 500,750,875,1000 -Seconds 70
docker run --rm --network none --entrypoint python3 -v "${PWD}/benchmarks/asbc:/asbc:ro" ksip:benchmark-driver /asbc/capacity/summary.py retention largerPool dotnet managedBound
docker run --rm --network none --entrypoint python3 -v "${PWD}/benchmarks/asbc:/asbc:ro" ksip:benchmark-driver /asbc/capacity/summary.py short reference configured managedCode overload search
```

The benchmark build includes the Python 3 summary environment.
Use `-Image ksip:my-release` to select a separately built KSIP binary.
The Kamailio image remains fixed. To stop a search between trials create
an empty `STOP` file under `benchmarks/asbc/results/capacity/<run>/`.
The runner exits with an error before starting the next trial. Completed
results stay available. One Docker project at a time can use this subnet.

### Reading a trial

- A clean trial needs every offered call accounted for by both endpoints,
  one INVITE response-time sample per call, no failed calls at either
  endpoint and a successful caller exit. Inspect sustained completion
  rates too. For runs of 65 seconds or longer the summary also checks
  the central completion rate against 95% of the offer, dropping the
  first and final two SIPp samples. The search and report apply the same
  [qualification rules](qualification.py). The summary recomputes that
  rate from SIPp timestamps, including for the early trials that used a
  different sampling interval. The search adjusts the rate and then
  bisects the observed interval. Use `-StartRate` to start near a previous
  result. Repeat before planning capacity.
- Wall calls/s includes startup of the caller, hold time and final drain.
  The request estimate for clean runs counts three requests per completed
  dialog divided by that time. It excludes OPTIONS and retransmissions.
  For measured packet counts use the [Asterisk benchmark](../README.md).
- Response time starts at INVITE and ends at the final 200. The SIPp
  clock in this lab reports multiples of about 4 ms. A zero is below
  that resolution. A failed run's latency omits unanswered requests and
  includes responses on dialogs that subsequently failed.
- Peak memory is the largest Docker stats sample for the proxy cgroup,
  not an instantaneous peak or process RSS. CPU is the arithmetic mean
  of Docker samples and can exceed 100% across cores. Caller and receiver
  resources are excluded. The proxy has a 1 GiB cgroup limit.
- `-MaxTransactions` writes a private copy of the KSIP configuration.
  The [default](../../../docs/adr/transaction-capacity.md) stays at 1,024.
  Raising it increases worst-case memory and scan cost. Short tests can
  finish before 32-second retained transactions begin expiring. The
  70-second runs span more than two retention windows.
- `-PeerRequestRate` raises the per-IP budget for configured peers only.
  The default is 100 new requests/s. The 500 setting accommodates the
  initial INVITE and BYE from a single synthetic caller. Global admission,
  ingress checks and transaction validation remain enabled.
- Local results include SIPp statistics, sampled resource data, proxy logs,
  the effective image ID and any generated config. These are ignored by Git.
  Keep the lab isolated and synthetic. Never publish raw signaling.
- The high-rate driver caps simultaneous calls at 5,000. When SIPp falls
  behind, compare `scheduled` with `created`. An incomplete offer cannot
  pass, even when every call the generator started completed.

## Initial stress sweep

Linux amd64 Docker Desktop, 12 logical CPUs, 19.53 GiB VM memory. The
host was shared with other build and test jobs. All variants ran
sequentially with capture off. Kamailio used its packaged shared-memory
settings. The original KSIP image used the same two workers, 16 queue
entries, 1,024 transactions and C#-compatible host profile for all guests.
The successful caller totals below are from ten-second offered windows.
Only the first column was clean on all four targets.

| Router | 200 at 20/s | 1,000 at 100/s | 10,000 at 1,000/s | 20/s p95 ms | 20/s peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kamailio | 200 | 1,000 | 4,147 | <4 | 12.61 |
| KSIP Rust | 200 | 488 | 484 | 76 | 5.33 |
| KSIP Go | 200 | 492 | 482 | 76 | 5.90 |
| KSIP C# | 200 | 304 | 279 | 200 | 64.44 |

The reference exhausted transaction shared memory at 1,000/s. The default
KSIP table filled around 500 completed calls because both INVITE and BYE
consume entries. The baseline Rust and Go runs both completed 1,050/1,050
at 15/s over 70 seconds. C# completed 1,045/1,050 at 15/s and 700/700 at
10/s. An interrupted Docker run is excluded.

## Why the implementation changed

[Callgrind profiles](../profiling/README.md) and the live trials exposed
separate latency and capacity limits.

1. A blocking UDP probe could delay work that was already complete.
   A bounded nonblocking wake-up now interrupts the receive wait while
   preserving queued CANCEL priority. At 20/s, p95 dropped to 4 ms
   for Rust, below 4 ms for Go and 64 ms for C#. All 200 calls passed on
   each. The table still filled at 100/s.
2. The parser validates borrowed Via authorities and avoids revalidating
   the full list. With 8,192 entries and a short-circuit timer scan, Rust
   completed 6,716/7,000 and Go 6,801/7,000 at 100/s. Copying only
   pointers during expiration with fewer redundant searches still lost
   calls, reaching 6,149 and 6,631 respectively. Rust passed 75 and 87/s.
3. Compact per-entry scan data lets the owner skip cold message fields.
   Mutable access invalidates every derived value. The full transaction
   key, peer and generation checks remain authoritative. The 16,384-entry
   run completed 7,000/7,000 at 100/s on both Rust and Go. The larger
   setting and code changed together. This is a measured configuration
   result. The experiment cannot isolate the contribution of each change.
4. Raising the configured peer budget to 500 improved the Rust result
   at 125/s from 5,253 to 8,171 of 8,750. Go completed all calls but
   had a 196 ms p95. The second flamegraph showed more work scanning
   retained entries during peer and dialog checks. Reusing the summaries
   there and searching recent responses first brought both SDKs to
   8,750/8,750 with a 4 ms p95. Fingerprints are rejection filters only.

## At a common 200 calls/s

The following 70-second trials each completed 14,000 dialogs at both
endpoints. The final KSIP Linux server (`ded1860`) used 16,384 transaction
slots and a configured peer rate of 500. The reference used its packaged
memory limits. C# did not reach this rate.

| Router | Wall calls/s | Estimated requests/s | Setup p95 ms | Peak MiB | Mean CPU % |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kamailio | 199.16 | 597.49 | <4 | 43.18 | 18.96 |
| KSIP Rust | 199.26 | 597.77 | 4 | 67.88 | 38.13 |
| KSIP Go | 199.33 | 597.98 | 4 | 67.20 | 30.77 |

The tiny wall-rate differences are within caller timing variation. The
reference used less memory and CPU. On an earlier reference run at 200/s
the caller reported 14,000 successes and the sink reported only 13,993.
That trial failed. The table uses the repeat with both counts matching.

## Sustained limits with the initial memory budgets

These are the highest clean offers observed with the initial budgets. The rates
in the second column are configured loads. Wall rates include drain.
Memory and CPU in this table were sampled at **different loads**.

| Router | Offer/s | Complete | Wall calls/s | Estimated requests/s | Setup p95 ms | Peak MiB | Mean CPU % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Kamailio | 400 | 28,000 | 398.21 | 1,194.63 | 4 | 69.57 | 36.54 |
| KSIP Rust | 250 | 17,500 | 249.02 | 747.07 | 4 | 82.82 | 37.01 |
| KSIP Go | 250 | 17,500 | 249.04 | 747.11 | 4 | 82.74 | 33.18 |
| KSIP C# | 30 | 2,100 | 29.87 | 89.62 | 60 | 82.20 | 132.89 |

Kamailio completed 21,000/21,000 at 300/s and 28,000/28,000 at 400/s.
At 450/s the caller completed 30,342/31,500 and at 500/s it completed
30,275/35,000. Both runs logged shared-memory allocation failures.
Increasing that budget could change the results.

Both Rust and Go completed 17,500/17,500 at 250/s. Two transactions
per dialog retained for about 32 seconds consume roughly 16,000 slots
at that rate. That leaves little headroom for bursts, forks or longer
transactions. The table limit and admission budgets protect the server
and remain active throughout the test.

At 300/s both callers first stalled at exactly 8,161 completed dialogs,
then resumed as older transactions expired. Both observed SIP 503.
Rust completed 18,114/21,000 and Go completed 18,007/21,000. The
completion plateau is consistent with table pressure. It does not
isolate that cost from the source budget and other admission checks.
Reducing transaction lifetimes to pass this workload would affect
retransmission and late-response behavior.

C# completed all 1,750 calls at 25/s. Its first 30/s trial on the final
image lost 38 of 2,100 calls. The repeat passed. The first 35/s trial
lost 218 of 2,450 calls and the second lost 124. Plan for variation
between runs. The earlier
profile showed a large cost for clearing Wasm memory during initialization.
Keeping a fresh Store protects invocation isolation.

The common profile excludes multiple behaviors from a complete access
proxy. See [coverage and gaps](../extended/README.md#sanitized-coverage-and-gaps).
These runs do not establish production capacity.

## Increasing memory budgets

We repeated the 70-second experiment with Kamailio's shared pool set to
256 MiB via `-KamailioSharedMiB 256`. Omitting that argument keeps its
packaged default. For KSIP we raised the optional transaction limit to
32,768 and the configured peer budget to 1,000 new requests/s. The
defaults remain unchanged. Each proxy still had a 1 GiB container limit.
The same guest binaries handled the calls. These runs used a shared
Docker Desktop host with some concurrent single-CPU build work.

At **500 offered calls/s**, both SIPp endpoints recorded 35,000 of 35,000
successful calls for each row.

| Router | Wall calls/s | Estimated requests/s | Setup p95 ms | Peak MiB | Mean CPU % |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kamailio | 498.31 | 1,494.94 | <4 | 83.28 | 25.87 |
| KSIP Rust | 498.28 | 1,494.83 | 4 | 161.30 | 59.70 |
| KSIP Go | 498.25 | 1,494.76 | 4 | 160.90 | 59.41 |

Kamailio used about half the memory and less CPU at the same offered
rate. Rust and Go both completed every call at 300, 400 and 500/s. At
550/s the Rust caller completed 21,451/38,500 and Go completed
23,617/38,500. The answering endpoint counted even fewer. At 550/s,
two requests per dialog require 1,100 new requests/s and roughly 35,200
retained transactions over 32 seconds. Both exceed the configured limits.
These losses cannot isolate the processing cost of the guest or parser.
The C# repeat with the same higher limits passed at 25, 30, 35, 45 and
50/s. At 50/s both endpoints recorded 3,500 completed calls, setup p95
was 40 ms and mean CPU reached 166.09%. At 55/s the caller lost 61
of 3,850 and at 62/s it lost 548 of 4,340. The lower-budget trials also
lost calls at 30 and 35/s. These tests do not isolate the effects of
changes to the server, configuration and host contention.

With the larger shared pool Kamailio also passed 52,500/52,500 at 750/s
and 61,250/61,250 at **875/s**, the highest clean offer tested. At 875/s
the proxy used 138.1 MiB peak and 45.08% mean CPU, with 871.41 wall
calls/s and an estimated 2,614.24 requests/s. At 1,000/s the caller
reported 70,000 successes, but the answering endpoint failed 15 calls.
That trial failed the two-endpoint check. These are individual trials
and do not establish a guaranteed rate.

### Highest clean 70-second offers with the larger budgets

These rows are at **different loads**. For resource comparisons use the
matched table above. The failure column gives the lowest higher offer
that failed in this series.

| Target | Clean offer/s | Higher failure/s | Wall calls/s | Estimated requests/s | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kamailio | 875 | 1,000 | 871.41 | 2,614.24 | 138.10 |
| KSIP Rust | 500 | 550 | 498.28 | 1,494.83 | 161.30 |
| KSIP Go | 500 | 550 | 498.25 | 1,494.76 | 160.90 |
| KSIP C# | 50 | 55 | 49.79 | 149.36 | 99.47 |

## Overload at a target of 10,000 calls/s

This five-second *schedule* requested 50,000 calls per router. SIPp held
at most 5,000 active calls and had a 17-second deadline. All four trials
failed. Even the reference needed more than 16 seconds to finish. The
KSIP callers timed out with calls still in flight. The different caller
and sink totals show why a single count cannot establish capacity.

| Router | Started | Caller successes | Sink successes |
| --- | ---: | ---: | ---: |
| Kamailio | 50,000 | 1,780 | 1,833 |
| KSIP Rust | 32,518 | 6,143 | 3,283 |
| KSIP Go | 32,650 | 6,166 | 3,621 |
| KSIP C# | 36,521 | 701 | 441 |

## Trial data

The [summary](trials.txt) includes failed offers. Each line represents
one finished trial. `base1`, `sustain1` and `sustained10` used the
original KSIP settings. `wake1` added receive wake-ups. `tune1` through
`tune3` compare transaction changes. `final4` and `peerload` bracket the
peer budget change. `scanload`, `edge`, `peak`, `bound`, `ceiling` and
`burst` use the KSIP image
`sha256:607e956651f2ee48b9d44902a417d3be1f011ca43d36bfed85c2bf81f7a84fdd`.
The `retention*`, `dotnetUpper` and `managedBound` runs used
`sha256:210a4efe7b4d877dfb78dd53365e181910b2f46281de00f35cf9df3ec198a964`.
All Kamailio rows use the same reference image. Only `reference256`
and `reference875` changed the shared pool to 256 MiB. Two exploratory searches were
stopped between trials to change candidates. Their completed rows are
included. The image and component build details are in the
[Asterisk report](../README.md).
