# SIP decisions under external I/O

Use the [conformance build](../README.md) to prepare `ksip-wasi-target`
with the debug KSIP server and validated component. The [HOMER lab](../../homer/README.md)
provides the pinned SIPp 3.7.3 and Asterisk 20.22.0 images. Run one project
at a time. The SIP network uses 172.29.78.0/24 and the [service network](../infra/README.md)
uses 172.29.77.0/24. Both are internal. No ports are published.

```powershell
./lab/external-services/sip/run.ps1 -Control
./lab/external-services/sip/run.ps1
./lab/external-services/sip/run.ps1 -Outage
./lab/external-services/sip/run.ps1 -Pressure
./lab/external-services/sip/run.ps1 -Soak
./lab/external-services/sip/run.ps1 -Managed
```

Each command creates a unique Compose project and tears down its own
volumes. The external build cache is read-only. Control uses the prebuilt
`artifacts/proxy.wasm` and the debug executable in `ksip-cache`. The first
control attempt failed on permissions at the root of that cache. Mounting
just the debug directory preserves its permissions. Direct runs pin the
fixture digest in an ephemeral configuration. This automatic pin is a test
convenience. Real deployments must approve artifacts independently.

## Direct test record · 2026-12-27

| Mode | Independent observations | Exit |
| --- | --- | ---: |
| Control | SIPp completed the dialog with Asterisk, one downstream INVITE, ACK and BYE. The receiver decoded 12 HEP observations | 0 |
| Direct | Two complete dialogs, 403 for a blocked customer, 200 CANCEL and 487 INVITE for a duplicated slow INVITE. One actual HTTP request per transaction. A concurrent 403 arrived at 53 ms before the 500 timeout at 485 ms on the HTTP/1.1 rerun. No late branch | 0 |
| Outage | Both collectors absent. Two calls, denial and cancellation succeeded. Four HTTP requests, 40 dropped spans, 36 attempted HEP records, 8 local UDP writes. Both queues settled to zero | 0 |
| Pressure | Eight HTTP attempts from twelve simultaneous slow INVITEs. Another 480 transactions returned their expected 403 or 500. SIGTERM during a confirmed additional slow request led to a clean exit in 37 ms | 0 |

The direct run decoded 44 sanitized UDP HEP records and received 50 OTLP
spans, including six guest invocations. The receiver checks a secret header
marker and the native router log is scanned separately. These are local
decoders. They do not establish persistence or searchability in HOMER.
An unavailable UDP receiver can still permit successful local writes.

The pressure run measured 8.13 transactions/s over 59.076 s in 120 batches of
four. Fast denial p50/p95/p99 was 51.87/62.14/64.29 ms. Timeout response
p50/p95/p99 was 491.70/503.78/507.93 ms. The p99 exceeded the configured
450 ms service deadline by 57.93 ms including scheduling and SIP processing.
This is end-to-end response time. Only the fixture counts directly establish
concurrent admissions. Mean router cgroup CPU was 17.12% of one core and
process peak RSS was 43,108 KiB on the shared Docker host. The cgroup also
included the small Python drain helper. During this run both telemetry sinks
were absent. These measurements cover the direct debug build and a synthetic
workload with no media assertions. They do not establish production capacity.

The pressure-only drain helper binds to the isolated signaling network and
accepts a single trigger from the designated synthetic peer. It checks the
identity of PID 1 before sending SIGTERM inside this test container. The
standalone caller waits for both the service request counter and the socket
closure. Compose then checks the router's actual exit code.

## Ten-minute pressure run

`-Soak` runs the pressure profile with 1,350 batches. Each batch interleaves
two fast denials and two deliberately slow external decisions. The test
requires every expected SIP status and ACK, checks request and effect
counters, and sends SIGTERM while another HTTP operation is pending.

On 2026-12-27 eight requests from the initial burst of twelve reached the
slow service. All 5,400 subsequent INVITEs had the expected outcome in
615.955 seconds (8.77 transactions/s). Denial p50/p95/p99 was
7.25/19.72/31.08 ms. The 450 ms deadline path measured
454.41/459.88/466.48 ms. No request reached the prohibited service and
the effect counter stayed unchanged. Mean cgroup CPU was 18.80% and
process high-water RSS was 45,664 KiB. Shutdown took 75 ms, exit 0.
This used the debug server on a shared Docker host with collectors absent.
The workload measures isolation under repeated delays, not answered-call
capacity or multi-tenant performance.

## Direct and pooled HTTP on the same server

Build `managed.wasm` as described in the [conformance lab](../README.md).
The managed profile uses one guest and one host process for both paths.
It alternates which path goes first, sends a single call at a time, and
uses the same service, `GET /allow`, downstream dialplan and SDP. The
HTTP/1.1 server counts only connections carrying business requests.
SIPp measures INVITE to the final 200 response, including routing and
Asterisk. Cold means the first call on that path, after server startup.

| Path | Completed | HTTP connections | First ms | Warm p50 / p95 / p99 ms |
| --- | ---: | ---: | ---: | ---: |
| 100 · WASI HTTP | 21 | 21 | 52 | 48 / 56 / 56 |
| 105 · Host pool | 21 | 1 | 52 | 48 / 56 / 56 |

On 2026-12-27 the debug build reused its managed connection. This small
sample of 20 warm calls per path showed no latency improvement. The same
run placed two calls to 103 requiring authenticated HTTP, a Redis increment
and a PostgreSQL lookup. The Redis inspector returned two and PostgreSQL
`pg_stat_statements` reported two customer lookups by the service role.
All 44 calls completed. The lab decoded 528 HEP records and 572 spans
including 44 guest invocations before per-operation telemetry was added.
The managed runner exited 0.

## Deferred decisions and end-to-end correlation

From the repository root, with the managed fixture and debug server built, run
the following checks sequentially. Both use private Docker networks.

```powershell
./lab/external-services/sip/run.ps1 -Continuation
sh lab/telemetry/correlate.sh --continuation
```

The first run completed 45 calls, exercised cancellation (487) and the slow
service deadline (503) on 106, and decoded 552 HEP records and 604 spans
including 49 guest invocations and three deferred operations. The second
routed four dialogs through the combined stack. HOMER returned all 12
observations per dialog. Grafana queried Tempo through the provisioned
data source and matched the SIP and operation traces. The 62 spans included
five invocations, three managed HTTP operations, two SQL queries, two Redis
increments, one direct WASI HTTP request and one deferred operation.
These are synthetic functional checks on 2026-12-27. Tokens and service
payloads must remain outside the exported attributes.

## Signed live replacement and revocation

Use the same Docker mount arguments as the [runtime procedure](../README.md).
Build the managed probe and its distinct candidate, and refresh the debug
server. Keep the service and signaling subnets free for this project.

```powershell
docker run @mount --network none ksip-rust-sdk:0.1.0 sh lab/external-services/build-guest.sh managed
docker run @mount --network none ksip-rust-sdk:0.1.0 sh lab/external-services/build-guest.sh candidate
docker run @mount --network none ksip-dev:0.2.2 forge build --locked --offline -p ksip --bin ksip
./lab/external-services/sip/reload.ps1
```

The networkless signer generates a throwaway Ed25519 key in tmpfs.
The router sees the public key and signed manifests. A helper in the
non-root test container accepts one fixed sequence from the designated
synthetic peer. It signals only the verified KSIP process in its own PID
namespace. The test stops and removes the entire project on exit.

User 166 checks redacted direct HTTPS observation. User 133 is a duplicate
INVITE followed by a trap after a committed reservation. An independent
statement count and row count must both be one.

The two probes answer marker requests with distinct 480 and 486 codes.
After an invalid signature the old marker must persist. During valid
activation, the test keeps one stream of slow direct HTTP and another
of deferred GETs active. It observes the new marker while old work remains
outstanding. The old deferred response must still return 480. User 161
traps before any attempt, allowing exactly one signed bootstrap fallback.
User 162 traps after direct access and receives a native failure. Rollback
uses a signed generation 3. Finally SIGUSR1 cancels active jobs and blocks
new attempts. The signed test uses synthetic UDP transactions. SIPp calls
and Asterisk teardown are checked independently by the other profiles.
