# 07 — Data-only configuration, generations and safe fallback

## 1. System configuration

TOML is a recommended first format; YAML may be supported as an equivalent schema. Neither can contain route expressions, embedded scripts, module-loading or dynamic native code. Configuration declares typed resources, capabilities, policies as data and limits. The guest implements policy decisions in WASM.

Host parses and validates typed config, canonicalizes defaults and compiles a new immutable snapshot. Use a schema version, reject unknown core keys and invalid values, validate uniqueness and references, keep secret references not actual secret values, and separate per-application/tenant typed config from host config. Expose a read-only sanitized snapshot through WIT scoped to the invocation's generation. Do not pass raw YAML/TOML or full environment into arbitrary guests.

Example values are illustrative (must be validated and tuned), not tested limits:

```toml
[server]
name = "ksip-edge-01"
workers = 8

[[listeners]]
transport = "udp"
bind = "0.0.0.0:5060"

[[listeners]]
transport = "tls"
bind = "0.0.0.0:5061"
certificate = "/etc/ksip/tls/cert.pem"
private_key = "/etc/ksip/tls/key.pem"

[wasm]
active = "/opt/ksip/routing/asbc.wasm"
fallback = "/opt/ksip/routing/fallback.wasm"
hot_reload = true
max_memory_mb = 64
invocation_timeout_ms = 50

[transactions]
max_active = 100000

[deferred]
max_pending = 10000
max_pending_per_aor = 10
default_timeout = "30s"
max_timeout = "120s"

[registrar]
default_expiration = "3600s"
min_expiration = "60s"
max_contacts = 10
storage = "redis"

[storage.redis]
url_env = "REDIS_URL"
pool_size = 32

[storage.postgres]
url_env = "DATABASE_URL"
pool_size = 32

[media.rtpengine]
enabled = true
endpoints = ["udp://rtpengine:2223"]
request_timeout_ms = 300

[destination_pools.asterisk]
probe_interval = "10s"
probe_method = "OPTIONS"

[[destination_pools.asterisk.members]]
id = "pbx-01"
uri = "sip:asterisk-01:5060"
weight = 100

[[destination_pools.asterisk.members]]
id = "pbx-02"
uri = "sip:asterisk-02:5060"
weight = 100

[security]
max_message_bytes = 65536
max_forwards = 70
ingress_rate_limit = 1000

[observability]
log_level = "info"
metrics_enabled = true
tracing_enabled = true
```

Additional schema design should cover: format version; tenant domain/trusted peers; component ABI and artifact digest; required capability allowlists for named pools/endpoints; resource limits per tenant/app; validation and fallback configuration; TLS renewal, probe thresholds, SIP timers, registrar flow settings; storage durability; admin endpoint access; log redaction. Distinguish settings reloadable as snapshots from listener/address changes requiring staged rebind or restart. Document breaking changes and defaults. Do not promise the example parses against existing KSIP until schema implementation/tests pass.

## 2. Generations

A generation is an immutable routing artifact + validated configuration snapshot + host ABI version + permissions. Transaction resources hold generation references until cleanup; dialog resources may also pin if their callbacks rely on old state semantics. Native services reused between generations have explicit compatibility, state schema and migration policies. Old config snapshots contain data/secret references, not copied private keys.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant H as KSIP
    participant V1 as Generation 1
    participant V2 as Generation 2
    H->>V1: INVITE A
    V1-->>H: Defer A (pin v1)
    Op->>H: Deploy candidate v2 + config
    H->>V2: Validate ABI, config, capabilities
    V2-->>H: Ready
    Note over H: Atomic active generation = v2
    H->>V2: New INVITE B
    H->>V1: Registration resumes A
    V1-->>H: Append branch A
    Note over H: Unload v1 only after last pin released
```

Candidate load workflow:
1. Read artifact from trusted staging location; hash/digest, validate signature if deployment policy requires it.
2. Validate WASM format, contract version, required imports/capabilities and resource limits; compile/cache with validated runtime version.
3. Parse/validate config, references, resource changes and state schema. Prepare necessary adapters/listeners without activating them prematurely.
4. Run bounded readiness/conformance validation without irreversible signaling or external effects.
5. Publish one generation pointer atomically; new events use it except events pinned to previous owners.
6. Observe health and traps; rollback active pointer to compatible known-good generation if required. Existing pinned transactions retain original semantics; recovery is explicit.
7. Retire old generation when reference count and all callback obligations reach zero. Limit retained generations/bytes and deployment rate; if pinned resources remain, reject or drain further deploys rather than forcibly unload without stated policy.
8. Record audit event (operator, artifact hash, new/old config hash, result). Expose state, health and pins.

Rollback is not process or database rollback. State stores are independently versioned. Prohibit incompatible shared state schema changes while old and new components coexist unless a migration with dual-read/write compatibility has been designed and tested.

## 3. Failure and fallback

| Failure stage | Host action |
|---|---|
| Candidate wrong ABI, invalid config, denied capability | Reject deployment; active generation unchanged. |
| Guest trap before commit | Discard staged edits and plans; use authorized compatible fallback against original input, only once/bounded. |
| Invocation budget exceeded | Interrupt execution; cancel/contain host operations where possible, apply failure policy. |
| Deferred continuation failure | Preserve native transaction; compatible recovery handler receives retained state schema and trigger. |
| After committed send / media allocation / billing | Recover from committed-effect journal; do not restart request forwarding or repeat billing blindly. |
| Unknown effect outcome | Reconcile via idempotency key/query if available; conservative recovery and cleanup. |
| Existing dialog handler fails | Continue mandatory native protocol handling; invoke compatible recovery/limited failure path. |
| No compatible fallback | Native legal failure response or safe cleanup according to current state; never invent a second final response. |
| Persistent trap storm | Circuit-break routing generation, rate-limit error logs, reject new eligible requests safely or switch known-good generation; preserve established state. |

Fallback policy must have capability permissions no broader than intended for the transaction/tenant. Limit recursion: primary -> one designated compatible fallback -> native recovery. A deferred continuation identifier/state schema cannot be interpreted by an unrelated binary merely because it is current.

## 4. Test and operational guarantees

Verify invalid artifact/config leaves active pointer unchanged, in-flight and deferred old generation resume, new transactions use new version, retransmissions use original state, repeated reloads do not leak instances or pins, old generation stays until last use, cap handling does not break existing call, incompatible fallback rejects, pre-commit trap has no effects, post-commit failure does not duplicate effects. Simulate external unavailable and unknown responses; observability should show generation IDs and effect status. See 10-testing-plan.md.
