# 07 — Data-only TOML configuration and operational rollout

These examples describe proposed typed settings, not implemented KSIP directives. Integrate with existing configuration schema and WIT host contract; canonical names/versions selected during repository inventory. No route expressions, custom scripting or dynamic module loading. YAML equivalent optional if existing parser supported. Keep secrets references, never literal production credentials; config delivered to guest sanitized/authorized.

## 1. Full example of hybrid configuration

```toml
[wasm.execution]
max_active_invocations = 256
max_suspended_invocations = 128
max_guest_memory_bytes = 67108864
max_retained_guest_bytes = 2147483648
# CPU budget and elapsed wall budget are distinct.
cpu_budget_ms = 50
invocation_wall_timeout_ms = 3000
max_queued_invocations = 256
max_store_resources = 128

[wasm.capabilities.network]
enabled = false
tcp = false
udp = false
dns = false
http = false
# Deny inbound guest listeners.
allow_listen = false

# Named network profile authorized for specific trusted component.
[wasm.network_profiles.routing-business]
enabled = true
tcp = true
udp = false
dns = true
http = true
allow_listen = false
dns_allowed_names = [
    "billing.internal",
    "postgres.internal",
    "redis.internal"
]
# DNS permission alone does not authorize a connection.
max_connections_per_instance = 16
max_connections_per_app = 128
max_inflight_requests_per_instance = 8
max_dns_inflight = 4
max_bytes_per_request = 1048576
max_bytes_per_response = 4194304
max_stream_bytes_per_invocation = 8388608
connect_timeout_ms = 1000
dns_timeout_ms = 500
request_timeout_ms = 2000
idle_timeout_ms = 1000

# Raw TCP rules authorize actual concrete IPs/ports.
# Example addresses are documentation-only; deployment replaces them.
[[wasm.network_profiles.routing-business.tcp_destinations]]
name = "customers-db"
host = "postgres.internal"
allowed_cidrs = ["192.0.2.10/32"]
ports = [5432]

[[wasm.network_profiles.routing-business.tcp_destinations]]
name = "routing-cache"
host = "redis.internal"
allowed_cidrs = ["192.0.2.11/32"]
ports = [6379]

# WASI HTTP allowed route, not an extra raw TCP permission.
[[wasm.network_profiles.routing-business.http_destinations]]
origin = "https://billing.internal:443"
allowed_cidrs = ["192.0.2.12/32"]
methods = ["GET", "POST"]
path_prefixes = ["/v1/customers/", "/v1/reservations/"]
allow_redirects = false

[wasm.applications.asbc]
# Associate with validated routing artifact / trusted deployment identity.
network_profile = "routing-business"
allowed_services = ["billing", "customers", "routing"]
# Actual tenant grants and secret policy are separate.
allow_guest_secret_refs = []

[services.http.billing]
base_url = "https://billing.internal"
allowed_cidrs = ["192.0.2.12/32"]
timeout_ms = 2000
connect_timeout_ms = 500
max_connections = 64
max_inflight = 64
max_queued_acquire = 64
max_response_bytes = 4194304
allow_redirects = false
auth_secret_ref = "env:BILLING_API_TOKEN"

[services.postgres.customers]
connection_string_env = "CUSTOMERS_DB_URL"
pool_size = 32
max_queued_acquire = 64
acquire_timeout_ms = 300
query_timeout_ms = 1000
max_rows = 100
max_result_bytes = 1048576
allowed_queries = ["customer_by_username"]
read_only = true

[services.redis.routing]
url_env = "ROUTING_REDIS_URL"
pool_size = 16
max_queued_acquire = 32
timeout_ms = 500
allowed_operations = ["get", "set", "delete", "increment"]
key_namespace = "app:routing"
max_value_bytes = 65536

[services.redis.registrations]
# Native registrar only, not granted to routing application.
url_env = "REGISTRATIONS_REDIS_URL"
pool_size = 32
timeout_ms = 500

[external_operations]
max_pending_per_transaction = 4
max_pending_per_tenant = 256
max_pending_global = 4096
max_result_bytes = 1048576
max_deferred_timeout_ms = 30000

[observability.external_io]
enabled = true
trace_sample_rate = 0.1
record_payloads = false
```

Global default network disabled above; named profile explicit application override only if deployment policy grants it. Define merge precedence unambiguously (global default versus hard deployment ceiling): a denied ceiling always wins; default-disabled profile can be replaced by authorized named profile; per-tenant grant intersects capability. Reject missing profile or service, invalid identity/capability or unknown key. CIDRs 192.0.2.0/24 are documentation addresses and not deployable endpoints. In actual Compose use explicit test subnet and static IPs or controlled resolution scoped to private network; production choose actual destination rules. Hostnames on TCP rule are an optional trusted resolution constraint in addition to actual address, not proof of hostname application identity. If pinned runtime cannot enforce that constraint, disallow that profile or document only address-level permission with explicit approval. HTTP path prefix validation uses normalized path segments; not unsafe string match. Raw TCP may not bypass HTTP-only restrictions.

Example sets a 3s wall deadline while parent transaction may have smaller remaining budget; host takes min. 64 MiB per Store and 2 GiB retained global cap means actual concurrency limited by memory not just number of Stores. CPU budget is conceptual, implement using fuel/epoch and measurements rather than claim exact millisecond CPU from Wasmtime. Verify limits actual. No production performance claims.

## 2. Validation and lifecycle

- Parse schema version, strict types, bounds, units, no unknown/duplicate keys. Check durations positive and nesting, finite numbers, max counts/bytes, URI origin/canonical addresses, CIDR/port validity, no broad critical address grants without reviewed exception. Validate total resources against process budget and default-deny semantics.
- Verify artifact imports and capability profile; allowed services/query IDs exist and compatible roles; credentials refs valid (do not print values); TLS and DNS policies, network environment proxy disabled, managed driver egress covered or separate trusted network.
- Do not expose secrets, provider administrative DSN, full environment, or other tenants' config through guest config API. Direct secret access only explicit scoped values, use secret refs and remote ACL. For direct fixture, provide synthetic scoped credentials; no generic secret dump.
- Atomic publish generation and service registry; apply current revocations/security ceiling. Reload invalid candidate rejects without replacing active. Unavailable optional service degraded with configured policy; required dependency readiness documented per scope.
- Credential rotation: new pool epoch, drain old within cap, revoke compromised immediately, terminate explicit affected direct sockets. Never redirect old work to unapproved target/tenant. Record audit.
- Liveness core independent of external outage. Metrics and admin status per service/profile; resource/queue visibility, connection counts, in-flight direct and managed operations, error and deadline; no secrets. Use per-service circuit breaker with defined recovery.
- Graceful drain: stop accepting new guest ops/requests as appropriate, preserve native correlated signaling, cancel/complete within deadlines, flush durable intents if relevant, close sockets/leases, release Store/registry/generation pins. No indefinite drain due to external service.
- Rollback routing/config pointer not external data rollback. Require compatible state version, current permissions & credentials and effect recovery.

## 3. Migration guide from previous architecture

| Existing item | Amendment |
|---|---|
| ksip:network/http, storage/sql, storage/kv | Keep optional host-managed capabilities; standard WASI HTTP/sockets also permitted by profile. |
| Earlier config specifying only named pool | Retain backward compatibility; direct network remains disabled unless new authorized profile provided. |
| Explicit defer for all asynchronous operations | Add bounded ordinary async invocation path; long wait continues via existing native continuation. |
| Fallback before native SIP effects | Also check external-effect risk marker and managed operation journal. |
| Pin routing generation/config | Pin service pool epoch where relevant; current revocation intersects old privileges. |
| Original HOMER observability | Add redacted native operation spans and metrics, no changes to HEP wire. |
| Prior test lab Asterisk/SIPp | Extend with external service fixtures and fault scenarios, no new SDK project. |

## 4. Runbook

Operator actions: inspect authorized profile/limits, test candidate configuration and DNS resolution, inspect active pool/suspended Store counts and wait age, drain or disable endpoint/service, revoke profile/credential, rollback compatible generation, reconcile uncertain operations via provider IDs. Log audit results. When pool exhausted, investigate admission/wait metrics, not unbounded increase connections; when service down choose explicitly permitted fallback/cached result or legal failure, never fail-open auth/credit without approved policy. If unknown write, do not retry until provider contract supports it. When guest toolchain incompatible, report unsupported import/driver and offer managed path; don't enable full host networking.
