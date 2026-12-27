# Synthetic capture load results — 2026-12-27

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
