# Synthetic capture load results — 2026-12-27

## Matched control and overload qualification

The follow-up used committed source `cd8c39fd662cb089429790ec1925c0bcb72340ba`
before the later SIP worker changes. Both Linux/amd64 musl releases came from
the same Dockerfile and browser-edge profile. In a disposable copy only,
the control replaced the two observation enable predicates with inline
constant false. This measures the runtime switches with the same metrics
listener and compiled sources. It cannot estimate the entire cost of adding
observability to an unrelated server version.

The initial sequential run passed six 700-call trials. The two control p95s
were 72 and 56 ms, producing a pooled 60 ms against 72 ms for disabled
and healthy. That comparison missed the provisional disabled threshold.
At 50 calls/s the first control overloaded with 1,237 successes and 2,263
failures. SIPp recorded 503 and the sequential ramp stopped.

The repeat synchronized the workloads in three isolated network namespaces
on the same Docker host. Each trial warmed up for 50 calls, offered 700 more
at 10 calls/s, and measured completions in the central 60 seconds using
SIPp RTT timestamps. The four trials per group all passed. The common rise in
third-trial latency illustrates why measurements taken at different times
on a shared host are a poor control.

| Release and configuration | Trial p95s ms | Pooled p50 / p95 / p99 ms | Central CPS | Mean CPU % | Largest sampled RSS MiB |
| --- | --- | --- | ---: | ---: | ---: |
| Constant-false control | 52, 52, 76, 56 | 48 / 56 / 76 | 10 | 2.82 | 16.41 |
| Capture off | 52, 52, 72, 56 | 48 / 56 / 80 | 10 | 2.73 | 17.01 |
| Full TCP capture | 52, 56, 72, 56 | 48 / 56 / 80 | 10 | 3.80 | 16.88 |

All 8,400 measured calls completed. Both relative p95 thresholds (5% and
10%) and the 90% throughput floor passed at this load. The independent
receiver decoded all 30,800 measured frames with three reloads per trial.
Mean producer time ranged from 41.65 to 63.73 µs and mean queue delay from
58.69 to 168.03 µs. Local encoded throughput was 39,608–39,754 B/s.

### Saturation at 50 offered calls/s

Each trial warmed up for 250 calls then offered 3,500. All six overloaded.
Every run generated 503 responses and ended with zero outstanding HEP
records and bytes. RTTs cover received responses, including calls that
subsequently failed. Completion rates below use wall time including drain.

| Mode | Completed by trial | Completed/s | p95 / p99 ms by trial | Mean CPU % by trial | Largest sampled RSS MiB |
| --- | --- | --- | --- | --- | ---: |
| Control | 1,233, 1,230 | 17.50, 17.45 | 424 / 604, 424 / 604 | 6.07, 5.90 | 18.30 |
| Disabled | 1,221, 1,234 | 17.33, 17.50 | 416 / 604, 428 / 604 | 6.05, 5.84 | 18.62 |
| Healthy | 1,235, 1,230 | 17.52, 17.44 | 412 / 588, 416 / 608 | 8.87, 8.87 | 18.44 |

Both healthy overload runs had zero exporter drops. The receiver decoded
20,744 and 20,704 observations, including failed transactions. Passing the
overload accounting check means the failures were observed and accounted
for. It does not make 50 CPS a supported rate. No test here identifies
production capacity or isolates parser cost from transaction processing.

Reproduce on a fresh output directory with PowerShell 7 and the guest and
SIPp prerequisites in the [lab instructions](README.md).

```powershell
./lab/observe-load/build-pair.ps1
./lab/observe-load/matched.ps1 -BinaryDirectory ".cache/homer/paired-$(git rev-parse HEAD)"
```

The matched run exited 0. The candidate SHA-256 was
`982341ae954e8d43c7dc03a1d66238ef72b6ac0deb4db9c8b761b185f7707936`.
The control was `213ca9c127177554c8ef56d106d10da9b264633578de088ecc88f108a7b37b62`.
The build script intentionally refuses to reuse an existing extracted tree.

## Earlier single-process trials

This is a bounded single-host lab result, not H1/H3 acceptance or a production
capacity claim. Ten sequential runs offered 650 stateful SIPp calls at 10 CPS;
all 6,500 calls completed with no SIPp failures. The total duration per run was
65.23–65.35 s, including startup and drain, with no separate warm-up. Achieved
completed throughput was 9.95–9.96 CPS. The test has no independently verified
60-second steady-state window. The SIPp upstream was synthetic, with no media.

| Mode | Run | INVITE-to-200 p50/p95/p99 ms | Mean CPU % of one core | Peak RSS MiB | HEP result |
|---|---:|---:|---:|---:|---|
| Disabled | 1 | 52 / 76 / 80 | 2.33 | 15.72 | 0 attempted |
| Disabled | 2 | 48 / 76 / 80 | 2.16 | 15.44 | 0 attempted |
| TCP healthy | 1 | 48 / 76 / 80 | 3.02 | 15.80 | 7,150 sent; 7,150 decoded |
| TCP healthy | 2 | 48 / 60 / 80 | 3.29 | 15.25 | 7,150 sent; 7,150 decoded |
| 10% sample | 1 | 52 / 76 / 80 | 2.66 | 15.36 | 693 sent and decoded; 6,457 filtered |
| 10% sample | 2 | 48 / 56 / 80 | 2.64 | 15.75 | 682 sent and decoded; 6,468 filtered |
| TCP stalled | 1 | 52 / 56 / 80 | 2.76 | 15.73 | 7,117 local writes; 19 expired, 13 unavailable, 1 uncertain |
| TCP stalled | 2 | 52 / 56 / 80 | 2.73 | 15.25 | 7,117 local writes; 19 expired, 13 unavailable, 1 uncertain |
| TCP refused | 1 | 52 / 72 / 80 | 2.82 | 15.30 | 7,150 unavailable |
| TCP refused | 2 | 48 / 52 / 60 | 2.73 | 15.78 | 7,150 unavailable |

RTT percentiles are nearest-rank over 650 SIPp INVITE-to-final-response
samples per row, not end-to-end call duration. Each enabled run attempted
7,150 observations. Healthy runs changed IDs three times under traffic: the
receiver decoded 3,601 frames for ID 1001 and 3,549 for 1002 in each run.
These are policy reloads within one KSIP process, not two deployed nodes.
All post-run admission and completion counters reconciled; retained and bytes
were zero. Sampled peak queue was at most 2,048 bytes and peak RSS 15.80 MiB,
but 0.5-second polling can miss transients. The 100 ms queue age expired 19
records in each stalled run; this is exporter queue aging, not storage retention.
The stalled receiver never read the stream: successful socket writes are not
receiver ingestion, and its decoded count is deliberately zero.

Two shorter recovery probes each ran 100 calls, then replaced the failed sink,
waited 12 seconds and ran 20 more calls. Both phases completed without SIPp
failures. The restored receiver decoded 213 frames after the stalled connection
(one uncertain and six unavailable observations during reconnection) and 220
after the refused endpoint. The short stall did not create the aging seen in the
sustained stall, so recovery after an actually aged backlog remains unverified.

## Execution and provenance

- Root `Dockerfile` build `docker build -f Dockerfile -t ksip:observe-load .`
  exited 0 and used Forge 0.2.2. Image ID:
  `sha256:ef68156516285995ca264777fb59c96b4106701c5cd54e2346b56733d5676b9d`.
  The source included concurrent uncommitted observability work; the exact
  source tree was not snapshotted, so the image ID is the strongest candidate
  identifier and this result cannot be attributed to a clean commit.
- Driver `ksip-homer-sipp:3.7.3` image ID
  `sha256:f503564704211a90300fc235e11e734b78884470de274dca1ae9412adffd6018`;
  SIPp 3.7.3. Component SHA-256
  `daf07d33587c183683fab7914f81e7ec4e49b8d53c9a763e35d7541e7cb289c7`.
  Docker server 29.10.2 reported 12 CPUs and 20,972,187,648 bytes memory.
  Other project containers existed; host load was not controlled or measured.
- Linux Docker with `--network none` ran the sustained command in README,
  using equivalent initial mounts under `/lab`, and exited 0. Recovery used
  the current `/config` and `/binary` mounts and the README command, exit 0.
  `verify.py` in the SIPp image returned 0 for all twelve result files.
  Raw synthetic outputs remain in ignored `lab/observe-load/out/`.
- Separate smoke: `.cache/homer/ksip` ran inside `ksip:homer-lab`, bound fixed
  loopback, returned `SIP/2.0 200 OK` to synthetic OPTIONS and exited 0.

The test does not establish an uninstrumented disabled-cost baseline, warm-up
stability, statistical confidence, capacity ramp, independent timer lateness,
sampling coherence, true multi-node isolation, storage size/retention,
collector indexing/search, Asterisk interoperability, TLS, burst/deferred
workloads, or real-time guarantees. No production readiness is claimed.

## Separate warmed trials — 2026-12-27

These results are separate from, and do not replace, the preceding experiment.
Each of ten sequential trials used a fresh KSIP process, 50 warm-up calls at
10 CPS, a one-second drain, then 650 measured calls at 10 CPS. All 6,500
measured calls succeeded; each measured interval lasted 65.23–65.43 seconds.
This interval includes SIPp startup and drain and does not independently
establish a stationary 60-second window. The four recovery probes each added
20 successful calls. RTT is INVITE-to-final-response; CPU is process CPU as
percent of one logical CPU; RSS and queue are sampled every 0.5 seconds.

| Mode | Trial | p50 / p95 / p99 ms | CPU % | Peak RSS MiB | Measured HEP outcome |
|---|---:|---:|---:|---:|---|
| Disabled | 1 | 48 / 56 / 80 | 2.36 | 16.65 | 0 attempted |
| Disabled | 2 | 48 / 76 / 80 | 2.45 | 17.00 | 0 attempted |
| Healthy | 1 | 52 / 76 / 80 | 3.90 | 17.04 | 7,150 sent and decoded |
| Healthy | 2 | 48 / 56 / 76 | 3.26 | 17.27 | 7,150 sent and decoded |
| 10% sample | 1 | 52 / 68 / 80 | 3.09 | 17.17 | 759 decoded; 6,391 filtered |
| 10% sample | 2 | 52 / 56 / 80 | 2.65 | 17.05 | 902 decoded; 6,248 filtered |
| Stalled | 1 | 52 / 76 / 80 | 2.97 | 16.96 | 7,130 local writes; 6 expired, 13 unavailable, 1 uncertain |
| Stalled | 2 | 52 / 76 / 80 | 2.94 | 16.98 | 7,132 local writes; 4 expired, 13 unavailable, 1 uncertain |
| Refused | 1 | 48 / 68 / 80 | 3.71 | 17.22 | 7,150 unavailable |
| Refused | 2 | 48 / 52 / 76 | 2.65 | 17.22 | 7,150 unavailable |

Throughput was 9.93–9.96 completed CPS including driver startup/drain. Each
healthy trial decoded 11 observations for each of 650 calls, without loss.
Each healthy trial also performed three successful capture-policy reloads.
The sampled trials captured 69 and 82 complete calls respectively: all 151
captured calls had 11 observations, with no missing Call-ID. The combined
151/1,300 fraction is 11.6%; this finite sample is not proof of a long-run
ratio or of coherence across every possible traffic pattern. The receiver
groups synthetic IDs in memory only and stores aggregate counts, not payloads.

After the sustained stalled trials actually expired queued records, a healthy
receiver was restored and each 20-call recovery probe succeeded; 218 of 220
observations were decoded per probe, with one unavailable and one uncertain
observation during reconnection in each case. Both refused-endpoint recovery
probes succeeded and decoded 220 observations each. Successful TCP writes to
the stalled receiver do not establish receipt. Counter conservation passed in
all trials; retained records and bytes were zero after each measured run.
Sampled peak queue occupancy was 10,240 bytes, below the 131,072-byte limit;
sampling can miss short peaks, and this experiment cannot prove a memory bound
over a long soak.

Against the provisional OBS-04 thresholds, all measured outage calls succeeded,
and healthy throughput was above 90% of disabled throughput with no observed
healthy receiver loss. The two disabled p95 values were 56 and 76 ms, and the
healthy values were 76 and 56 ms: their arithmetic means are both 66 ms, but
the large run-to-run variation and concurrent host activity do not support a
reliable 10% latency-gate verdict. There is no uninstrumented baseline for the
disabled-overhead gate. The stalled sink creates export pressure but is not a
demonstrated SIP capacity overload. OBS-01/03/04/05 therefore remain partial,
not accepted: no long soak, sustained saturation, task/permit or generation-pin
leak measurement, independent timer-lateness measurement, or production gate.
Fresh processes per trial are restarts, not repeated restart/reload under a
single continuing call. No storage retention, media, Asterisk or HOMER search
is assessed here.

Provenance: repository HEAD was `ec91079d2e0fba6b4691f4d85655f237cb16eaa4`
with concurrent uncommitted changes; the image is the candidate identifier,
not a clean-source attribution. `ksip:homer-lab` saved manifest configuration
was `sha256:63b9d1a11efb81d686d491ce7ed831492a4d444b396b40bb0b43a801cd70919e`
(Linux manifest `sha256:5ca2952f9cee05b49261d059a83b2f9712d368303658eae7756eca3bc65ba351`);
copied executable SHA-256 was
`45b8c8836b413ff86c94c28bb0493dca032034f59413044a7056516c56c1b982`.
The SIPp image Linux manifest was
`sha256:79e87986c88de9a3cd4fc4d31aa72582d998849bbaa9e9bdb6d417366da005ef`;
the component SHA-256 was
`daf07d33587c183683fab7914f81e7ec4e49b8d53c9a763e35d7541e7cb289c7`.
Docker server 29.10.2 reported 12 CPUs and 20,972,187,648 bytes memory.
Other KSIP development and HOMER/Asterisk functional containers ran during
the experiment; host load was neither isolated nor quantified.

The README Docker command with the pinned copied binary and arguments
`--warmup 50 --calls 650 --rate 10 --repeats 2 --recovery --label measured-`
exited 0. Docker `/lab/verify.py 'measured-*'` exited 0: 10/10 result files
passed, including SIPp successful/failed call counts, RTT counts, accounting,
queue limits, healthy receiver totals, coherent sampled call counts, reloads,
recovery and measured elapsed duration. Raw synthetic logs and results remain
under ignored `lab/observe-load/out/`.
