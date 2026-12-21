# 03 — TOML configuration, typed snapshots and service injection

## 1. Contract

Configuration is data, never code. TOML is the canonical format. Optional YAML later deserializes into the identical typed model with no executable tags, expressions, inheritance or template execution. No KEMI preprocessor. Native Rust uses Serde typed structures with strict unknown-field checks for engine sections. Application data is an independent structured subtree validated against the guest's schema. Explicit precedence: built-in defaults, one deployment TOML, explicitly documented environment/secret references; no silent merging of arbitrary files. Duplicate keys and invalid types fail startup. Redact secrets and preserve path-qualified errors. TOML dates/times and non-finite numbers either explicitly normalize or reject in app data before JSON conversion; do not lose integer precision silently.

![Configuration flow](../diagrams/05-config.svg)

## 2. Three namespaces

| Section | Consumer | Examples |
|---|---|---|
| server/listeners/transactions/wasm/routing | Rust only | listeners, native timers, limits, package paths |
| services/security | Rust only | connection pools, TLS, allowlists, secret references |
| application | routing guest | domains, feature flags, dispatcher group targets, push timeouts |

See `../examples/server.toml` for a complete illustrative data-only fixture. Named listener/service IDs validated at startup. Guest never receives database passwords, TLS private keys, raw secret references or global config unless explicitly needed and approved. Config is not routing: no `if`, `switch`, actions, expressions or routing graph. App-specific data such as a list of gateways or a feature toggle is allowed because the program decides how to use it.

## 3. Loading pipeline

1. Read bounded file bytes, reject invalid TOML. Deserialize typed engine settings and application subtree. Apply explicit defaults with recorded source. Validate port ranges, listener duplicates, network addresses, TLS file access, timer relations, worker and queue limits, service types, budgets, manifest and allowed paths.
2. Resolve references to secret provider (environment/file/vault implementations as configured) into native secret containers; never interpolate into guest JSON. Prevent file path traversal and unintended env expansion. Missing required secret rejects generation.
3. Build immutable service graph (pooled HTTP/SQL/Redis, resolver, health tracker) and application capabilities. Reuse unchanged pools across generations; version changed ones and drain old leases. Test readiness and TLS verification without side effects beyond controlled health probes.
4. Validate application subtree against JSON Schema bundled with component. Reject additional keys when schema requires, require ranges and enumerations, check referenced listener/service IDs. Host validates structure; guest `initialize` validates semantic relationships such as route groups and feature requirements.
5. Serialize canonical bounded UTF-8 JSON application snapshot, with generation identifier, schema version and digest in separate metadata. JSON is used **once per instance initialization**, not as the routing ABI. Preserve number types or reject out-of-range integers; SDK decodes into native typed config. No unbounded recursive maps. Optional CBOR later only if proven necessary.
6. Warm candidate component instances using identical snapshot. Each instance stores immutable typed settings. No reread TOML per SIP message. Initialization failure leaves prior generation active. On reload produce new snapshot/generation, not mutable globals shared with live calls.

### Alternative mechanisms

Generic `get-string(key)` is convenient for diagnostics but string-heavy and easy to misuse. Generating application-specific WIT types tightly couples application schema to host deployment. Snapshot + schema is default: independent config evolution, idiomatic structs, low hot-path cost. Engine passes only authorized capability handles/names to guest; references validated at deployment and every use.

## 4. SDK experience

Go developer defines ordinary `Config` with JSON tags and validates it during `Initialize`; Rust uses Serde, C# uses `System.Text.Json`. Decode with strict unknown fields and integer range checks. SDK provides initialization helper and test fixtures, not a required dynamic lookup API. No global configuration mutation at runtime. `Config()` returns read-only view or a copy; code must not assume all instances share mutable objects. Example `../examples/config.schema.json` aligns with sample TOML.

## 5. Changes and rollback

Classify changes: (A) guest app config/code -> new routing generation, atomic activate; (B) named pool settings -> new service graph and leases with draining; (C) listener address, TLS listener type, worker topology, transaction timing -> explicit native reconfiguration or restart after documented validation; (D) secrets revocation -> immediate deny where necessary, even old generations; (E) storage schema -> coordinated migration, not automatic TOML reload. Old transaction uses its pinned config and service view unless security revocation supersedes it. Security policy is the intersection of generation permissions and live operator revocations.

File watcher should debounce and only stage fully written files; production use explicit `ksip deploy` transaction with expected active generation CAS, not arbitrary file changes. Persist last-known-good artifact/config metadata and desired active version; define startup behavior if active package fails initialization (approved fallback or fail closed). Config hash excludes plaintext secrets but records secret reference versions where possible. Audit who deployed, what changed (redacted), old/new generation and result.

## 6. Acceptance

Invalid TOML, missing key, unknown engine key, wrong app type, undeclared service, secret absence, invalid TLS, conflicting listeners and malformed schema all reject before active pointer changes. Same guest code with new valid config uses new snapshot on new transaction; in-flight transaction still sees old snapshot. Config fixture never embeds secrets or production IPs. Guest cannot read host file/env; authorization tests verify a named handle cannot access another pool or arbitrary address.
