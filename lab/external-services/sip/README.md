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
