# External I/O qualification · Linux Docker · 2026-12-27

The [runtime procedure](README.md) builds a test component with the pinned
Rust SDK image, Forge 0.2.2 and wasm-tools. The host uses Wasmtime 48.0.12,
WASI 0.2.12 and the optional ksip:services 0.1.0 contract. Use fresh disposable
volumes for each variant. [Fixture controls](infra/README.md) specify the
HTTP service, PostgreSQL 17.7 and Redis 7.4.7. The [SIP procedure](sip/README.md)
uses SIPp 3.7.3 and Asterisk 20.22.0. Keep the artifact, credentials and
diagnostic output out of version control.

| Procedure | Execution |
| --- | --- |
| Direct and database | Run the README commands with the database argument in both scripts. The standard runtime must refuse the component. |
| Managed | Use the managed argument in both scripts. The second command runs a separate generation and fault test on the same isolated network. |
| SIP | Run `./lab/external-services/sip/run.ps1` with no switch, then `-Control`, `-Outage`, `-Pressure`, `-Managed` and `-Continuation` separately. Use `sh lab/telemetry/correlate.sh --continuation` with the combined stack. Run `./lab/external-services/sip/reload.ps1` after building the distinct candidate. |
| Native | In the Linux development image run `forge test --offline --locked -p ksip-runtime --lib`. Existing transaction owner, generation and continuation tests run with the ksip and ksip-transaction suites. |

## Results and boundaries

| IDs | Status and evidence |
| --- | --- |
| ABI-01, ABI-03, ABI-04, ABI-06 | Passed. Real external component initialized, strict linker refused it, concurrent fast work finished while one Store was held, cancellation and traps returned permits. |
| ABI-02, ABI-05 | Passed. An approved component whose HTTP import version was changed was rejected. A CPU loop, 64 MiB growth request and 60 retained handles exhausted their respective budgets. A subsequent invocation succeeded. |
| NET-01 through NET-05 | Passed. Real HTTP, framed TCP echo, ACL-scoped Redis, PostgreSQL SCRAM and bound query, immutable name pins. |
| NET-06 through NET-10 | Passed for the pinned profile. No dynamic resolver or proxy lookup. Denied names, IP and port mismatch, mapped IPv6, link-local, metadata, loopback and administration pins rejected. Authorized GET returned 302 with zero redirected effects. Raw TCP to that HTTP endpoint was denied. |
| NET-11 | The HTTP policy admits only a host header and GET. No proxy environment is inherited. CONNECT, upgrade, altered host and extra headers have native policy tests. |
| NET-12, NET-16 | Unsupported imports are absent. UDP, server sockets and public-address profiles are disabled. No UDP qualification. |
| NET-13, NET-14 | Passed. TLS with the configured CA succeeded, mismatched hostname failed, oversized and delayed responses respected limits. |
| NET-15, OBS-IO-07 | Single-deployment pressure admitted eight slow operations out of twelve and recovered. [Two isolated deployments](sip/rotation/README.md) passed CPU and handle exhaustion, parallel saturation and recovery. Tenant mismatch is refused during configuration. Shared-process multi-tenant traffic is unsupported. |
| SVC-01 through SVC-04 | Passed. Authenticated HTTP, redirect, 503 and timeout, named query with exact decimal and NULL, injection-shaped bound input, denied statement and guest role control. |
| SVC-05, SVC-06 | Slow statements and excess rows rejected. The TLS overlay observed a held advisory lock, required a competing query to wait for the configured 100 ms lock timeout and verified a clean query after release. No transaction handle or multi-statement operation is exposed. |
| SVC-08, SVC-09 | Passed. Concurrent increments, host key rejection, remote ACL and independent Redis values. |
| SVC-07, SVC-10 | Passed. Binary SET, GET, DEL, expiring key and an injected MOVED reply. The denied endpoint received zero HTTP requests. |
| SVC-11 through SVC-14 | Shared pool, bounded acquisition and recovery, unknown service denial and redaction passed. There are no cross-tenant handles. The synthetic comparison measured one managed connection for 21 HTTP requests and 21 direct connections. |
| SIPIO-01 through SIPIO-06 | Passed under the standalone proxy. Native duplicate handling, ACK, CANCEL 200 and INVITE 487, 403 denial, real Asterisk relay and teardown. Independent counters and shorter deadline test passed. |
| SIPIO-07 through SIPIO-10 | Passed across runtime, native owner and SIP tests. No Store while deferred, cancellation before dispatch, revoked and late result suppression, one completion per owner revision. The 45-dialog continuation run decoded 552 HEP records and 604 OTLP spans including three deferred operations. |
| SIPIO-11, SIPIO-12 | Passed in the [linked two-process lab](sip/registration/README.md) with `registration/run.ps1`. Each of three calls created two guest sessions with zero still live during parking and one authenticated HTTPS request despite duplication. A signed reload kept the original grant, no new branch followed a winner, and both valid 2xx dialogs received ACK and BYE. |
| EFF-01, EFF-04, EFF-06 | Passed for trap classification and committed SQL. A pre-attempt trap remained eligible for configured fallback. A SQL insert survived a guest trap once. A rejected request did not mark an attempt. |
| EFF-02, EFF-03, EFF-05 | Passed. A TCP write followed by a trap disabled replay. The HTTP provider committed before dropping the reply. The guest observed an unknown result and confirmed it via a separate GET. Withholding a real Redis INCR reply produced an unknown journal entry and an independent GET returned one. |
| EFF-07 | Native owner rejects replay once forwarded. No new external post-branch fallback is enabled. |
| REL-05 | Passed. Revocation during an active deferred call suppressed the result, rejected later invocations and emptied idle pools. |
| REL-01 through REL-04, REL-06, REL-07 | Passed in the generation manager and the signed SIP lab. Generation 2 served a new request while generation 1 held an async wait and a deferred job. Both shared the registry. The original generation resumed with the expected timeout and all leases drained. An incompatible registry, unsupported ABI and a fifth retained generation were rejected. Collection allowed activation through generation 6. Credential changes require a new deployment. |
| REL-08 | Optional cluster profile skipped. The existing cluster owns registrar records only. External jobs stay process-local and configuration rejects combining these owners. Restart loses live Stores, sockets and transactions. Reconcile remote effects before replay. |
| OBS-IO-01, OBS-IO-03, OBS-IO-06 | Passed. Four dialogs through HOMER and OTel produced 48 searchable HEP records and 62 spans, including HTTP, Redis, SQL and defer. Marker checks passed. The separate outage test preserved routing with both collectors absent. |
| OBS-IO-02 | Passed for direct HTTPS. One redacted WASI HTTP span reported a five-byte response and no inferred business operation. TCP observation reports connection outcome only. Opaque encrypted database traffic was not exercised. |
| OBS-IO-04, OBS-IO-05, OBS-IO-08, OBS-IO-09 | See the measured SIP procedure for latency, pressure, shutdown, direct versus pooled HTTP, Asterisk control and observer checks. Debug-build results under shared host load are not production targets. |

The separate TLS run returned exit 0. Managed authenticated HTTPS, Redis
with its plaintext port disabled, PostgreSQL with the backend SSL flag set,
wrong-name rejection and lock recovery passed with disposable lab roots.
The first signed SIP run passed its wire assertions but its log check missed
the bootstrap activation. The corrected run checked one activation for each
of generations 1, 2 and 3, one rejected signature and exactly one approved
fallback. Twelve direct and twelve deferred slow calls were started during
the signed activation. SIGUSR1 canceled both wait types and a subsequent
invocation made no HTTP request. The corrected run returned exit 0.
The extended rerun also returned exit 0, with eleven slow calls of each
type during activation. After a duplicate INVITE and guest trap, both
pg_stat_statements and the reservation table showed exactly one insert.
The signed lab verified the direct HTTPS span separately before replacement.
The managed conformance and generation run returned exit 0. It observed
27 HTTP requests on 19 connections, seven slow requests, two TCP echoes,
two distinct reservation effects from two writes and zero denied-target
requests. The generation and Redis reply-loss test took 19.27 seconds.
An earlier full workspace test was interrupted by a Docker daemon outage
during compilation. The targeted rerun used one build worker. The subsequent
Linux Docker workspace run passed. The [ten-minute pressure run](sip/README.md#ten-minute-pressure-run)
also passed all 5,400 expected decisions, denied-target and shutdown checks.

The [rotation lab](sip/rotation/README.md) also verified process replacement
with a new TLS root and HTTP credential, stale credential rejection, canary
routing and promotion after removing the original provider.

See the [deployment guide](../../docs/external-services.md) for remaining
trust boundaries, deadlines, revocation and effect recovery.
