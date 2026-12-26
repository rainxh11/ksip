# 11 — Observability, security and operations

## 1. Native telemetry

Use structured Rust tracing with OpenTelemetry-compatible context and metrics as appropriate. Host emits native lifecycle events even on guest trap. Allow bounded guest log/metric events through WIT; namespace names, validate cardinality and sanitize values. Never require a guest callback for core health visibility.

| Signal | Recommended content |
|---|---|
| Logs | timestamp, node, generation, event ID, transaction/branch/dialog correlation, tenant (safe representation), outcome, error category. |
| SIP metrics | ingest rate, parse rejects, retransmits, response class, transaction/branch active and timer expirations. |
| Registrar | binding count, changed/expired contacts, flow loss, registration failures. |
| Dispatcher | health state, probes, latency, active branches/dialogs, reservations, failover/drain. |
| Deferred | active waits, index size, queue length, resumed/cancelled/expired, duplicates suppressed, wait duration and cleanup. |
| Media | relay latency, allocation, failures, orphan cleanup, session state and statistics if permitted. |
| WASM | invocation latency/fuel, instance/memory use, traps, timeout, fallback, denied capabilities, active/retired generation pins. |
| External I/O | named service, latency, quota/pool exhaustion, errors, timeout, late completion and unknown outcome; omit payload/secrets. |
| Accounting | outbox backlog, emitted/delivered/deduped events, reconciliation failures. |
| Cluster | owner/stale epoch, event lag/dedupes, repository failure and flow routing. |

Use bounded label sets (no per-Call-ID metrics labels; use logs/traces for high-cardinality identifiers). Provide /metrics and readiness/liveness on dedicated protected endpoint. Optional HEP export to HOMER (siptrace replacement) and local packet dump subject to explicit redaction, access and retention. Redact authorization, keys, passwords, push tokens, PII, sensitive headers/body by default. Never place trace/audit data in guest-visible unrestricted shared storage.

## 2. Management and runbook

One authenticated control plane over Unix socket and/or gRPC/HTTP. Logical command suggestions (not existing CLI):

| Command | Behavior |
|---|---|
| ksipctl status | Component/config version, health, uptime, degraded services. |
| ksipctl routing validate | Candidate artifact compatibility and config validation, no activation. |
| ksipctl routing deploy | Stage, validate, atomically publish generation, audit. |
| ksipctl routing rollback | Return active pointer to compatible known-good generation, preserve pinned work. |
| ksipctl routing generations | Active, draining, pin counts, bytes and retirement blockers. |
| ksipctl transactions list | Paginated scoped request/branch status. |
| ksipctl transactions deferred list | TSILO dump replacement; redacted wait/deadline/owner info. |
| ksipctl transactions deferred find | Filter authorized tenant/AoR; no raw continuation blobs. |
| ksipctl registrar list | Authorized contact inspection, expiry and flow ownership. |
| ksipctl destinations list / drain | Health snapshot, maintenance mode and safe reload semantics. |
| ksipctl metrics / traces | Authorized diagnostics, bounded queries. |
| ksipctl drain | Stop admitting new work as configured, retain correlated operations, finish/timeout within stated limits. |

Audit configuration and routing changes, secret/key actions and destructive commands. Enforce authentication, least privilege, tenant scoping, replay protections and network isolation. Expose no public unauthenticated administrative mutation via SIP listener. Validate command input. Do not implement an unrestricted remote shell as exec replacement.

Alarm examples: rising native timer delay, repeated traps/fallback, cap on retained generations, pending deferred quota, overdue CDR queue, media allocation/cleanup divergence, DB timeouts, probe storm, cluster stale epochs. Provide explicit operator recovery procedures: isolate bad generation, reject further reload, compare active/pinned versions, drain node, restore external service, reconcile outbox/media resources; do not forcibly unload active generation or replay all pending calls.

## 3. Deployment and lifecycle

- Pin Rust toolchain, Wasmtime, dependencies, container images and compatible WIT schemas. Track licenses and attribution of reused components; no assumption that a direct port has the same license as an independent equivalent.
- Build release image with non-root user, minimal privileges and read-only artifact/config mounts. Restrict outbound access to intended services, and isolate management network.
- Deploy routing artifact and config snapshot as one versioned rollout unit. Verify integrity, ABI, capabilities and readiness; reject invalid candidates without service interruption where feasible.
- Use canary deployment after single-node validated reload. Cluster generation rollout and state schema compatibility must preserve transaction ownership and old state.
- Separate liveness (process healthy) from readiness (can admit traffic) and degraded optional services. A broker outage should not automatically restart a working SIP core.
- Graceful shutdown: stop admission, preserve retransmissions/correlated messages during drain, allow configured wait/transaction termination, close media resources according to policy, flush durable event intent, close listeners/connections, release resources. Document what is lost at forced exit.
- Back up persistent config, key metadata, registration/accounting stores per policy. Never promise that restoring those stores restores live calls.
- Resource knobs: per-source/tenant ingress, concurrent connections, message/header/body sizes, parse work, active transactions/branches/dialogs, deferred waits and state, event queues, WASM execution/memory/instances, service requests/responses and timeouts. Measure before tuning.

## 4. Failure-mode checklist

| Condition | Protection |
|---|---|
| Untrusted traffic floods host | Ingress quotas before guest, parser limits, overload policy. |
| Guest loops or grows memory | Fuel/epoch plus memory/time/host operation budgets. |
| Guest tries arbitrary network/file/process | Capability allowlists and sandbox; no raw unrestricted access. |
| Unauthorized destination/header rewrite | Native state validation and egress rules. |
| Malicious external payload | Parser/byte limits, typed schema, TLS and target validation. |
| Broken deployment | Candidate validation and atomic active pointer, compatible fallback. |
| Outage of optional service | Bounded circuit breaker, explicit fail policy. |
| Storage/cluster inconsistency | CAS/versioned events, dedupe, defined consistency, owner epochs. |
| Leaked transaction/relay | Lifecycle cleanup, resource metrics, reconciler, fault tests. |
| Key/token compromise | Rotation policy, scoped access, encrypted secret storage, audit. |

## 5. Completion checklist

Security review of native parser and guest host imports; conformance tests for denial and exhaustion; load tests with waits/old generation pins; deployment rollback and retention; admin and tracing redaction; documented supported roles/features and known limitations.
