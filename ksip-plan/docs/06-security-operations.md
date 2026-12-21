# 06 — Security, performance, management and operations

## 1. Threat model

Threats: malicious SIP traffic, malformed framing/header injection, unauthenticated relay, flooding, compromised guest, malicious package, service credential exfiltration, SSRF, SQL injection, cross-tenant state access, memory/CPU abuse, supply-chain poisoning, unauthorized deployment, replay of side effects, and failures in native host functions. Wasm isolation reduces exposure but is not an absolute security boundary; runtime/host bugs still matter. Consider separate worker processes for higher-assurance untrusted multi-tenant hosting; first version assumes trusted operator-deployed guest packages while enforcing sandbox and quotas.

### Capability model

Host grants intersection of deployment manifest requests, operator policy, current revocations, tenant, event phase and scoped resource. Deny by default. Each import checks grant, no ambient authority. Guest cannot directly open SIP sockets, issue arbitrary external traffic, read files/env, invoke native libraries, or access other applications' state. Standard WASI imports linked individually; no default inherited privileges. Service names are not credentials. Named key sign/verify with algorithm and context restrictions; keys remain host-side. TLS peer verification on outbound services. Native relay validation enforces permitted next hops or domain policy even if guest compromised. Do not trust arbitrary SIP headers as identity; use authenticated transport or verified identity and explicit trust zone. A fallback never widens authorization.

### Defensive protocol checks

Bound datagram/framing/Content-Length, number/size of headers, URIs, body, pending TCP buffer, connection count, transactions per source, branch count, DNS recursion and routes, rate of REGISTER and INVITE. Reject CR/LF header injection, invalid URI, invalid reply status/phase, conflicting Content-Length, invalid transaction handle. Validate Max-Forwards and loops. Protect digest nonce expiry/replay, algorithm policy (RFC 8760), verify JWT algorithms/issuer/audience/expiry/key rotation, avoid accepting untrusted `alg` or arbitrary key URL. Redact Authorization, Contact push tokens, SDP as needed, account IDs and credentials. Bound logs; never echo guest error strings in SIP responses.

### Resource budget table (illustrative defaults, tune from measurements)

| Budget | Initial fixture | Enforcement |
|---|---:|---|
| guest linear memory | 32 MiB | store limiter + pool global cap |
| CPU-bound callback | 5–10 ms wall deadline target | epoch/fuel and scheduler |
| guest host calls | 128/event | counted + bounded payload |
| callback input/output | 64 KiB each | aggregate cap |
| concurrency | 64 guest slots in small lab | queue cap + deadline |
| continuation payload | 16 KiB | validation |
| HTTP | 2 s and 256 KiB response | async timeout + allowlist |
| branches | 8/transaction | native validator |
| state values | 16 KiB | scope quota and TTL |

These are not production recommendations or measured results. Distinguish callback CPU budget from end-to-end transaction/operation deadlines. Epoch ticker must progress independently of guest execution. Fuel/epoch cannot interrupt arbitrary host blocking code; all host calls bounded, async or separate worker, with cancellation. Memory limit excludes some host allocations and runtime overhead, so enforce global RSS/capacity too. Avoid logging large bodies or high-cardinality labels.

## 2. Performance plan

![Worker architecture](../diagrams/08-workers.svg)

Compile Wasm offline from routing path; share Wasmtime Engine, preinstantiate, warm and benchmark pooling. Keep Rust parsing single-pass with lazy accessors and safe preservation of unknown headers; prefer batch metadata to repetitive boundary calls. Shard transaction/registrar state, bounded async queues, no global mutex on hot path, avoid unbounded per-packet tasks. Use monotonic timer wheels or equivalent benchmarked scheduler; make time source injectable. Avoid holding instance across external I/O. Compare fresh pooled allocations vs reused initialized instances under tenant isolation. Measure GC-heavy language runtime overhead separately. Distinguish CPS (new calls/s), messages/s, active calls, registrar writes/s and end-to-end setup time. Test UDP and TCP/TLS/WSS separately.

### Targets and measurement

| Metric | Aspirational initial target |
|---|---|
| pure guest callback overhead | low tens of microseconds |
| simple local routing | below 100 µs p50 (exclude network) |
| complex local decision | below 1 ms p95 (exclude external I/O) |
| prepared generation pointer activation | below 10 ms |
| routing-only hot swap listener interruption | zero observed |
| lost in-flight transactions due solely to swap | zero observed |

Run matched hardware, CPU affinity, Rust release build, pinned dependencies and scenario; warm up, record p50/p95/p99, RSS, allocations, CPU, network loss, timeout counts. Compare native no-op host, Rust guest, Go guest and Kamailio baseline with equivalent behavior. Report exact hardware, tool versions, traffic model, duration and confidence; no raw arithmetic benchmark as SIP claim. Include long soak with registration churn, active dialogs, slow dependencies and repeated swaps; check memory/pool leaks. Define SLA only after measurements.

## 3. Observability

Structured tracing spans: receive -> transaction match -> guest invocation -> commit -> branch send -> response; operation IDs link asynchronous callbacks. Fields: tenant, generation digest/ID, listener, transport, method, status class, transaction/branch correlation (hashed or access-controlled), outcome, latency and effect status. Logs must omit sensitive headers and credentials by default. Metrics: receive/parse rejects, retransmissions, active tx/dialog/registration counts, guest trap/timeouts, queue/pool wait, host call duration, service errors, fallback attempts/success/blocked, generation refs, canary traffic, native timer delay, memory and CPU. Cardinality budget: no Call-ID or URI as metric label. Prometheus endpoint restricted, OpenTelemetry export optional; SIP trace/Homer via redacted bounded exporter. Health: liveness native loop; readiness active validated router + required listeners/services; separate degraded state, avoid restart storms on temporary dependencies.

## 4. Management API and CLI

Use protected local Unix socket or TLS management listener with RBAC/mTLS/token policy; separate data-plane and admin routes. No public deploy endpoint by default. Audit all mutation requests. Idempotent operation IDs and expected-generation CAS; concurrency bounded. Conceptual CLI (not shipped):

```sh
ksip init --language go
ksip sdk generate --world ksip:routing@0.1.0
ksip build
ksip test
ksip validate router.ksip --config server.toml
ksip deploy router.ksip --stage
ksip activate --generation 42 --expect-active 41
ksip status
ksip rollback --to 41 --expect-active 42
ksip drain --generation 42
```

API operations: stage artifact, validation report, activate, canary policy, rollback, list generations/refs, drain, config validation/reload, service health, safe transaction inspection, metrics and audit. Auth roles reader/operator/deployer/security admin. Protect transaction payloads and config. Audit actor, artifact digest, expected/current versions, outcome and timestamp. Rate-limit compile/deploy and status queries. Persist config and artifact metadata atomically; local trusted artifact store with retention/GC that respects refs. Sign releases and publish SBOM; pinned dependencies, audit/advisory scanning, reproducible build where practical.

## 5. Operational deployment

Run non-root with only necessary capabilities, read-only container filesystem except controlled data/cache, no Docker socket, private service network, explicit ports, secret mounts; OS limits and cgroups supplement Wasmtime. Separate admin network. Backup state/schema and artifacts; document restore and rollback. Native binary upgrades use rolling nodes with SIP-aware draining and flow affinity; different from guest hot reload. No guarantee active TCP flows survive process restart. Cluster replication later: define ownership/fencing and consistency rather than relying on Redis alone. Test degraded dependency behavior, controlled shutdown, security revocation and restart. Production runbook: stage -> verify -> canary -> promote -> monitor -> rollback if eligible; if state incompatible, hold new traffic and follow migration recovery.
