# 08 — External service capabilities

## 1. Integration approach

Build host adapters as statically linked Rust clients for commonly required protocols, or use a small external service when native dependency/privilege/complexity warrants it. No dynamic native module loader. Routing components call typed services and can include compatible pure libraries; they cannot automatically import native shared libraries, use arbitrary OS sockets or read the host filesystem.

All adapters have: named config resources, tenant/capability ACL, connection pooling where applicable, bounded requests and responses, deadlines, rate/concurrency quotas, cancellation semantics, failures classified as denied/invalid/unavailable/timeout/conflict/unknown outcome, tracing, redacted diagnostics, and test fixtures. Use host secrets or mTLS, not secrets embedded in components. Never hold SIP transaction locks while performing external operations.

## 2. Interface contracts

| Service | Operations | Design notes |
|---|---|---|
| SQL | Named query/execute, parameter binding, optional bounded transaction or named stored procedure | PostgreSQL first if existing deployment uses it; MySQL, SQLite or others later. Typed scalar/row data, tenant authorization, row/byte limits, cancellation/timeout. Avoid arbitrary admin SQL. Use separate roles for auth, route lookup, billing, accounting. |
| KV / cache | get/set/delete, TTL, CAS, increment as supported | Local memory first; Redis for distribution/persistence; document atomicity/failure differences. |
| HTTP | Authorized method, URL/service handle, headers, body; async result | Named endpoint allowlist, DNS/redirect revalidation, TLS, body/time limits, explicit idempotency and timeout/unknown logic. No unrestricted SSRF-prone network API. |
| DNS | SIP route resolution, constrained lookup | Host resolver, caching and TTL validation; network policy enforcement. |
| Events | Subscribe to selected typed events, publish versioned data | Bounded queues, schema evolution, ordering partition key, dedupe at consumer. |
| Broker | Publish/consume via approved service and topics | NATS/Redis Streams candidate for cluster events; Kafka/RabbitMQ optional for durable integrations; do not require every broker. |
| Directory/auth | Credential verifier, group lookup, identity/alias | Credential material remains host-controlled. RADIUS/LDAP via specific adapter where required. |
| Media | RTPEngine offer/answer/delete/query | Branch/dialog-aware resource lifecycle, see 06. |
| Push | Wake previously authorized device using stable effect ID | Mock in tests, actual provider via authorized HTTP/broker; token secrecy. |
| Jobs | Named privileged operation with typed parameters | No guest shell execution or arbitrary OS commands. |

Do not expose unbounded SQL transactions across a deferred SIP wait. Read/query operations may be retried according to idempotency; writes and charging require explicitly safe retry protocol. Define behavior if external operation finishes after SIP transaction already terminated.

## 3. Accounting and charging

Core emits structured, correlated lifecycle events: request accepted/rejected, branch attempt/result, dialog early/confirmed/terminated, registration event, media session status, and final transaction disposition. Choose CDR schema (tenant, call/dialog IDs, timestamps, selected route, status, durations, reason, per-branch details if required). Forked calls and multiple 2xx responses require explicit policy for billable records; avoid assuming one Call-ID equals one billable dialog.

For durable billing/CDR use outbox/queue with stable accounting event IDs, durable consumer, reconciliation, schema version, duplicate suppression and retention. Emission after commit, crash recovery and delivery lag must be documented. Avoid blocking SIP worker on logging sink. Credit-control needs host-managed admission reservations, quotas and timeouts, external billing authorization, reservation release on all failures, and role-appropriate call termination; proxy may not be able to originate valid BYE for arbitrary established dialogs. Integrate with PBX/B2BUA when necessary. RADIUS/Diameter are optional adapters, not initial dependencies.

## 4. Presence and supplementary services

Implement native UAC and subscription lifecycle semantics first: SUBSCRIBE/NOTIFY, refresh, expiry, event package, dialog/route context, sequence state, authorization and publication expiry. Support PUBLISH/store/notification policy only when scoped. Translate committed dialog/registration/voicemail events into notification data for BLF (dialog-info), MWI, registration info, conference, etc. Handle subscription churn, multi-device subscriptions, stale sequence, privacy, max notify fan-out and service restart. XCAP/RLS/SCA advanced features are optional service implementations, not required by the SBC.

MSILO replacement: store accepted SIP MESSAGE body and content metadata in durable mailbox/queue, with recipient identity, TTL, delivery attempts, dedupe, privacy, quota, and cleanup. A registration event schedules delivery; independent of original INVITE lifetime. Define status returned to sender as accepted/queued versus delivered. MSRP, SMS, XMPP and messaging conferencing can remain external adapters.

## 5. Specialized carrier systems

Number portability, ENUM, least-cost, GeoIP and fraud scoring are policy/data APIs. Keep expensive datasets outside individual guest copies if warranted; provide bounded cached lookups and immutable snapshots. STIR/SHAKEN, Diameter, IMS auth/registration/charging/QoS, IPSec, SIP-I/T, OSP and location-based services require dedicated standards and deployment review. Prefer service adapters and staged acceptance tests when requested.

## 6. Readiness, failures and test

Separate core readiness from optional upstream availability. Surface degraded capability and apply configured routing policy where safe. Mock HTTP service should support success, delayed, timeout, 5xx, duplicate result, connection drop and unknown commit outcome; DB test failures include stale records, pool exhaustion, crash/retry, CAS conflict, permission violation and invalid data. Broker tests include duplicates/reorder, disconnect and backpressure. Use synthetic identities/credentials; no calls to actual push/billing/carrier services.
