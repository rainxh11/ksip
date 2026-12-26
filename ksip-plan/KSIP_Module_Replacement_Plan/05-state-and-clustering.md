# 05 — State, shared storage and clustering

## 1. Explicit state scopes

| Scope | Lifetime | Examples | Ownership |
|---|---|---|---|
| Invocation | Single guest call | calculations, temporary parsed models | guest linear memory |
| Message | Processing this message | staged header/URI edits | host invocation context |
| Transaction | Until transaction freed | selected routes, tries, wait metadata | host transaction owner |
| Branch | Until branch cleanup | target, relay handle, branch retry data | transaction owner |
| Dialog | Until dialog expires/terminates | tenant, accounting, topology and media references | host dialog registry |
| Registration | Until binding removal/expiry | path, instance ID, flow, push association | contact repository |
| Node-local shared | Independent of call | atomic counters, TTL cache, destination snapshot | native concurrent service |
| Distributed | Across nodes | registrations, quotas, routes, owner metadata | cluster repository |
| Durable | Survives restart | accounts, CDR, offline messages, outbox | database/service |

AVPs and pseudo-variables are replaced by typed values, local variables and explicitly scoped host metadata. Do not use mutable guest globals to replace shared HTABLE: multiple guest instances may be created, destroyed, pooled or replaced. Metadata storage needs named namespace, schema version, bounded keys/values, ownership, expiry, version/CAS and cleanup. State keys used by different applications/tenants must not collide.

## 2. Native KV service

Implement local memory first, with sharded locking or actor ownership, monotonic TTL, safe expiration and eviction, byte/key/tenant quotas, bounded scans and metrics. Allow get, set, delete, set-if-absent, compare-and-swap and increment with well-defined expiry semantics. Define atomicity at entry/namespace level; multi-key transactions are not implied. Keys/values are bytes or typed serialized data; use versioned schemas for shared data. Use host entropy or secure service for security-related identifiers.

Distributed KV is a separate provider with documented consistency behavior, not a drop-in assumption that all local atomics work across cluster nodes. Define CAS, TTL and failure semantics for each adapter. Use external Redis with authenticated configured pool, timeouts and bounded retries. Do not silently fall back from cross-node quota/lock semantics to local memory during outages; specify fail-open/closed per non-critical/critical operation.

## 3. Registration repository

Store canonical tenant + AoR, contact identity/binding key, URI, expiry, registration sequence, q, method support, Path, received address/transport, instance/reg-id when applicable, flow owner/ID, validated push parameters and revision. Use standards-compatible registration comparison, expiry, wildcard deregistration and CSeq/Call-ID handling. Persist wall-clock expiration metadata when necessary but use monotonic time within a live process. Reject or clamp invalid expiry according to configured protocol policy. Authenticate/authorize before committing registration. Events follow successful commit (consider transactional outbox or reconciler for distributed storage).

Redis or SQL can hold registrations, but a shared binding record does not move its TCP/TLS/WebSocket connection. A node routing to a binding must reach the owner or suitable Path. On disconnect mark flow unavailable and update affected contacts according to SIP Outbound policy.

## 4. Cluster architecture

```mermaid
flowchart LR
  C1[Caller] --> N1["KSIP A<br/>owns INVITE transaction"]
  C2[Mobile client] --> N2["KSIP B<br/>owns signaling flow"]
  N2 --> R[Shared registration repository]
  R --> E[Committed registration events]
  E --> B[Cluster event bus]
  B --> N1
  N1 --> N2
  N2 --> C2
```

Arrows between nodes represent event delivery and distinct SIP routing/flow-owner access, not transport migration. Choose an explicit inter-node signaling route or controlled flow-delivery mechanism with loop prevention, authentication, and correct SIP Via/Route semantics. A bus event alone cannot forward SIP over another process's socket.

### Ownership and failure model

- Pin transactions and branches to a node/epoch. Distribute only necessary routing metadata and event references. Serialized actor ordering or equivalent provides local state transitions.
- Encode owner, tenant and lifetime in validated internal handles; prevent stale owner delivery after restart.
- Deliver versioned registration events to owners with at-least-once semantics and dedupe. Handle lost events by reconciliation/rechecking the repository until deadline. Avoid a single global listener fan-out without bounds.
- Load balance new requests; maintain retransmission/CANCEL and dialog routing affinity where required. Record-Route/Path policy communicates stable cluster routing identifiers without exposing internal topology unnecessarily.
- Persist topology mappings and dialog metadata if failover scope needs them. Keep topology encryption/signing keys and mapping schemas compatible across deployment generations.
- State exactly what survives: routes/config can be redeployed; durable metadata and registrations may survive; socket connections cannot migrate; active transaction timers/branches do not magically survive process loss. Full transaction replication is a separate later design.
- In split-brain or store outage, apply explicit per-capability degradation. Fail closed for authorization/credit operations unless an approved policy states otherwise. Never send duplicate branches due solely to conflicting owners.

## 5. Tests and operations

Test TTL/CAS/atomic counters, no namespace collisions, concurrent writes, limits, restart recovery, stale revisions, duplicate/out-of-order cluster messages, node outage, expired flow, unavailable shared store, and cross-node deferred registration. Verify cleanup and owner routing via trace IDs. Export pending keys/bytes, cache hit rates, repository latency, event lag, duplicates and rejected stale owner epochs without logging secret state.
