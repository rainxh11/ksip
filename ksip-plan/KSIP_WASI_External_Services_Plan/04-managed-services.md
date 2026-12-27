# 04 — Optional native managed services and WIT

## 1. Why optional managed services

A component can directly use standard WASI networking with a compatible client. Host-managed services are an optional optimization for high-throughput, credential-sensitive or lifecycle-critical operations. A native connection pool can serve many guest instances across compatible generations and keep secrets out of guest memory. This is not an attempt to wrap every external library. Build HTTP, PostgreSQL and Redis first; other services only on measured need.

```mermaid
flowchart LR
   G["Authorized routing invocations"] --> ABI[Managed WIT capabilities]
   ABI --> V[Scope + quota + deadline + effect validation]
   V --> R[Immutable service registry]
   R --> H[HTTP client / pool]
   R --> P[PostgreSQL pool]
   R --> K[Redis pool]
   H --> HR[Approved REST endpoint]
   P --> DB[DB]
   K --> RS[Redis]
   H --> O[Typed outcome / trace]
   P --> O
   K --> O
   O --> G
```

## 2. Registry and common contract

Service is declared as typed config name with provider, schema/config revision, secret ref, allowed applications/tenants/operations, network trust, resource limits and failure policy. Resolve service name by host context; never accept arbitrary DSN/endpoint as named pool. Use immutable registry snapshot, pool key includes service identity + tenant/credential scope + config fingerprint + credential epoch. Compatible generation may reuse pool; changing endpoint/auth/TLS/role creates new pool, old drains safely. Native pools never depend on guest memory. Quotas independently limit service pool size, total queued acquire, operation count/bytes/time, per-tenant leases and outstanding jobs. Admission rejects quickly under overload. Use async drivers; candidates reqwest/hyper, sqlx/tokio-postgres, redis crate existing repo-compatible versions; qualify APIs and cancel behavior. Do not introduce redundant ORM layers or drivers merely to match Kamailio connector names.

### Common error and operation model

- Stable typed errors: denied, not-configured, unsupported, invalid-argument, quota-exceeded, unavailable, deadline-exceeded, canceled, conflict, response-too-large, protocol, unknown-outcome, internal. Sanitize diagnostic category; no raw driver exceptions containing secret/query values.
- Each managed call gets operation ID, scope, deadline, operation class (read/known idempotent/potential write), effect status, result byte budget, cancel token.
- Direct standard WASI calls retain standard error semantics; map to host diagnostics, do not invent unsupported WIT errors. Guest can handle failures natively.
- For short I/O host await returns typed bounded result within invocation. For long I/O, explicit job/intent in committed defer decision, stable operation ID, fresh completion event/handle. No long-lived SQL transaction or borrowed connection across continuation. Use bounded result buffer retained until owner consumes/expiry.
- Retry policy explicitly per operation: safe connect/pre-send failure or proven idempotent read/write with stable key. A timeout does not mean not committed; provider idempotency is not promised globally. See 06.

## 3. HTTP capability

Allow request with named service, relative normalized path and query or structured URL within configured origin policy, method, bounded safe headers/body, remaining timeout, optional idempotency key for approved writes. Host manages connection reuse, TLS, DNS, credential attachment, per-service retry/circuit breaker, status/headers/body result. Preserve HTTP status as HTTP (4xx/5xx not automatically same as network error); guest decides route based on result. Body can be bounded bytes or supported stream, do not claim unlimited size. No arbitrary auth override, unapproved headers, redirects or cross-origin request. Separate timeouts for acquire/connect/header/body/total and actual I/O quotas. Retry only safe method/semantic contract; GET is not necessarily side-effect free if external service is poorly designed. Treat declared read-only operation as contract with trusted service.

Example policy use:
```text
customer = HTTP("billing").request(GET, "/v1/customers/<encoded-user>")
if status == 200: parse typed customer policy and decide
else: choose explicit unavailable/deny/cached policy
```
Example is illustrative, not new DSL or language SDK. Guest may instead use standard WASI HTTP for the same purpose.

## 4. PostgreSQL and SQL capability

Provide named SQL pool, typed parameter binding (no string interpolation of untrusted SIP fields), bounded query/read and execute for permitted roles, result rows/columns with explicit NULL/type mapping, row/byte cap and streaming/cursor optional. PostgreSQL first. Choose supported typed scalar model (bool, signed integer, float if needed, exact decimal/string representation, text, bytes, timestamp/UUID explicit), schema/column metadata, preserve NULL. Do not coerce decimals/phone numbers into lossy floats. Prepared query registry is preferred default for routing operations; allow parameterized arbitrary SQL only explicitly permitted role and policy. Do not claim keyword filtering enforces read-only; remote DB privileges, transaction read-only where useful and verified RLS/tenant identity enforce. Never use shared superuser or owner role across tenants; reset session settings/transaction state thoroughly before pool return.

Pool acquire deadline, statement timeout, lock timeout, idle transaction timeout where configured/supported, per-operation max rows/bytes, max open/acquire queue; bound serialization. Async driver cancellation is best effort; server may still run query or commit. For cancelled or unknown connection state, discard/quarantine connection rather than return dirty lease. Test with actual server (slow query/lock), no connection leak, transaction rollback on failure if still open. For short multi-step transaction optionally provide invocation-scoped transaction resource with explicit begin/commit/rollback and short TTL, tenant scope, no arbitrary cross-invocation handle transfer. Prefer atomic stored procedure/named execute for long business workflows. On trap cleanup uncommitted open transaction; committed write irreversible. Never hold SIP lock during DB operations. SQL result data untrusted; verify expected schema and policy.

Example named query definition data-only: `customer_by_username` parameter type text, result columns id, balance decimal, routing_group text; SQL statement configured/registered as trusted data, not routing code. Bind username from message, select least-privilege account. Do not embed SQL credentials in WASM.

## 5. Redis capability

Host-managed Redis is distinct from in-memory HTABLE/KV and direct guest Redis. Provide named service, typed get/set/delete with TTL, compare-and-set/increment when semantics supported, optional approved hashes/sets and bounded multi-key operations. Namespace keys per tenant/app where required, define encoding to prevent prefix confusion; remote ACL command/key patterns defense in depth. Cap key/value bytes, pipeline length, result size, pool connections and queue. Respect atomicity per command; multi-command transaction/Lua scripts optional per explicit operation permission and tested semantics. Do not offer unrestricted raw command interface by default; commands such as dangerous administrative operations, arbitrary scripts, broad key scans or cross-tenant pubsub disabled unless reviewed. Redis cluster redirection/MOVED/ASK only to approved endpoint scope and credential policy; never follow arbitrary untrusted redirect targets. For direct client, server ACL and network policy apply instead of WIT controls. Retries of INCR, LPUSH, destructive writes may duplicate; only retry when known safe or using explicit idempotency design.

Redis pub/sub and long-lived streams: not hold a normal routing invocation forever. Host-owned bounded subscription service with event dispatch, auth, ordering/dedup and explicit ownership; optional later. Redis used by native registrar should remain separate service/principal from arbitrary application cache even on same server. Never let guest mutate authoritative native contact/transaction storage directly.

## 6. Language-neutral WIT sketch

Below illustrates one cohesive contract, not production-ready binding or an actual SDK. Use existing package structure and versioning; validate syntax and compile host bindings before commit. Each interface belongs logically to a package, actual names selected after repository inspection.

```wit
package ksip:services@0.1.0;

interface types {
    enum error-code {
        denied, not-configured, unsupported, invalid-argument,
        quota-exceeded, unavailable, deadline-exceeded, canceled,
        conflict, response-too-large, protocol, unknown-outcome, internal
    }
    record service-error {
        code: error-code,
        operation-id: option<string>,
        // bounded safe diagnostic; not raw driver error
        message: string,
    }
    variant value {
        null-value,
        boolean(bool),
        integer(s64),
        text(string),
        decimal-text(string),
        binary(list<u8>),
    }
    record header {
        name: string,
        val: string,
    }
}
interface http {
    use types.{header, service-error};
    record request {
        method: string,
        relative-path: string,
        headers: list<header>,
        body: list<u8>,
        timeout-ms: option<u32>,
        idempotency-key: option<string>,
    }
    record response {
        status: u16,
        headers: list<header>,
        body: list<u8>,
    }
    call: func(service: string, req: request) -> result<response, service-error>;
}
interface sql {
    use types.{value, service-error};
    record row { values: list<value> }
    record result-set {
        columns: list<string>,
        rows: list<row>,
    }
    // named, pre-authorized query; parameterized by native driver
    query: func(service: string, query-id: string, parameters: list<value>)
        -> result<result-set, service-error>;
    execute: func(service: string, statement-id: string, parameters: list<value>,
                  idempotency-key: option<string>)
        -> result<u64, service-error>;
}
interface cache {
    use types.{service-error};
    get: func(service: string, key: string)
        -> result<option<list<u8>>, service-error>;
    set: func(service: string, key: string, val: list<u8>, ttl-ms: option<u64>)
        -> result<_, service-error>;
    delete: func(service: string, key: string) -> result<bool, service-error>;
    increment: func(service: string, key: string, amount: s64)
        -> result<s64, service-error>;
}
```

These are bounded byte-returning short-I/O examples. Actual interfaces may use stream/resource types; attach scope in host Store data or existing authorized invocation context, not caller-provided tenant. Async host implementation can await without blocking the host; versioned Component Model async/futures optional if qualified. For explicit continuations define existing route decision variant that contains typed I/O intent(s) and state, host job ID and completion event; avoid exposing long-lived WIT handles in serialized state. Do not introduce textual API/DSL interpreting method chains.

## 7. Optional adapters and operations

- MySQL/MariaDB and other databases: add only after demand; use same typed service abstraction if semantics compatible, avoid hiding differences.
- NATS/Kafka/RabbitMQ/MQTT: optional async publish and durable outbox for critical messages; bounded subscription events, delivery/dedup semantics; no generic exactly-once claim.
- gRPC/WebSocket/custom protocols: direct compatible library over allowed WASI capabilities or separate service; managed adapter optional.
- File-based SQLite: native service with explicitly authorized durable path; not grant arbitrary guest file access.
- Health/status: report service down/saturated/degraded, not restart SIP host for optional service outage. Native mandatory auth/billing may fail closed or use explicit policy; never silently bypass authorization.
