# 02 — Wasmtime / WASI ABI and runtime integration

## 1. Version and import qualification (first milestone)

WASI has multiple generations and evolving Component Model async interfaces. Choose **one supported baseline** in the target repo, recommend WASI 0.2/Preview 2 if existing component/runtime integration already supports it. Evaluate WASI 0.3 and Component Model async only as qualified optional feature; do not silently upgrade ABI or require guest compatibility on day one. Distinguish WASI 0.1 core modules from 0.2/0.3 components; a core module cannot be assumed to import the component interfaces. Use only version-matched crates and validated artifact/adapter paths.

Record actual Wasmtime version, wasmtime-wasi/wasmtime-wasi-http versions and features, Rust toolchain, component import/export package identifiers and versions, target artifact format, async API availability, verified socket and HTTP policy hooks, and tested compatibility fixture. Read pinned tagged docs/source (online docs may point to development versions). Do not require language SDK development; test minimal WIT conformance components or upstream fixtures, and optional compatible off-the-shelf library artifacts if available. Do not assert mainstream drivers compile on all languages; record tested guest toolchain and versions if any.

| Surface | Baseline | Gate |
|---|---|---|
| WASI 0.2 I/O + sockets | Standard pollable/input/output streams, TCP connect, IP lookup. | Test actual imported WIT, socket policy for every outbound use and quotas. |
| WASI 0.2 HTTP | Standard outgoing handler/types, response futures/body streams, async mediation in host. | Control every request authority, resolved address, redirect and resource/deadline. |
| WASI 0.3 / Component Model async ABI | Optional runtime and toolchain capability. | Verify async import/export, streams/futures, task cancellation and limits on exact pinned runtime. |
| WASI 0.1 artifacts | Only if existing runtime supports them through reviewed compatibility path. | Do not promise sockets or HTTP via preview1 adapters. |
| KSIP WIT | Existing routing + new optional versioned service interfaces. | Validate WIT parser and host binding/conformance tests. |

## 2. Integration design

Use distinct linker configuration/Store data per allowed component profile; don't register unrestricted imports to fix instantiation. Validate imported capabilities against manifest at deploy time and per-call permission at runtime. Reject missing/denied imports with actionable validation error. A component may need standard clocks/random/IO and limited stdout; grant explicitly and bound logs. No ambient env, preopened filesystem, process or raw OS handle access. Determine how to safely link standard interfaces that are permitted but with individual denied methods. Use linker async equivalents as supported.

```rust
// Illustrative embedding design, not drop-in Rust.
// Match concrete type names and features to pinned Wasmtime version.
struct StoreState {
    wasi: WasiContext,
    http: WasiHttpContext,
    resources: ResourceTable,
    scope: InvocationScope,
    policy: Arc<NetworkPolicySnapshot>,
    current_revocations: Arc<RevocationRegistry>,
    budget: Arc<InvocationBudget>,
    services: Arc<ServiceRegistrySnapshot>,
    effects: Arc<EffectTracker>,
}
```

Current Wasmtime documentation describes socket address checks, IP lookup, TCP/UDP controls and async embedding; verify pinned APIs such as WasiCtxBuilder::socket_addr_check, allow_ip_name_lookup, allow_tcp/allow_udp. Never call inherit_network for guest profile. Socket check may provide only concrete SocketAddr/use, not original DNS name; do not treat it as full hostname-policy enforcement. Default-deny address/use callback plus real DNS and network restrictions as described in 03. If runtime cannot enforce per-use authorization, DNS scope, resource accounting or cancel/deadlines, disable affected standard import/profile or provide controlled compatible implementation/proxy. Do not silently advertise a capability with unenforced limits.

WASI HTTP outgoing handler: qualify pinned WasiHttpView or equivalent outgoing send hook. Wrap validation and actual dial path (authority, scheme, port, DNS, IP, redirects, TLS), per-request inflight and streaming limits, authorization before request begins. If default outgoing HTTP client bypasses socket policy, install own checked dialer/HTTP host implementation. Check this using integration tests, not assumption. WASI HTTP and sockets may have different networking code paths; one must not bypass the other.

## 3. Async execution model

Wasmtime Rust-level async host calls can suspend guest execution and return executor control; guest may perceive a synchronous import while host awaits nonblocking I/O. WASI 0.2 stream/poll based interfaces may work with this; true async component ABI is an optional future/qualified path, not necessary to avoid blocking the host. No guarantee of transparent native language async/await on every guest. See 05 for scheduling and continuation strategy.

- Each ordinary route invocation owns or exclusively leases one Store/instance and scoped resource table until completion/cancel. No concurrent access from unrelated requests; no arbitrary multitenant instance reuse.
- A waiting guest generally keeps memory, handles, stack/future and generation pinned. Release executor worker, not necessarily Store. Bound concurrent suspended invocations and retained bytes, fair queue/admission.
- Short HTTP/query/read/write waits may use async invocation with negotiated byte/deadline limits. For long waits return native defer/operation handle and finish guest invocation; use fresh Store at resume, bounded serialized metadata.
- Configure async call support, fuel/epoch interruption, CPU yield/limits, memory/table/instance limits and total wall-clock deadline; independent host operation timeouts. A timed-out host I/O future must not keep unbounded background work.
- Avoid sync imports, blocking DNS/connect, blocking DB client, blocking TLS or compression; if a library cannot be interrupted, isolate bounded blocking executor and deny or report unknown side effects, not use unbounded spawn_blocking.
- Define cancellation integration for chosen pinned Wasmtime API: drop/cancel call safely, revoke invocation context, ensure I/O resources destructed or closed, quarantine Store after trap if reset guarantees absent. Test in-flight futures/streams cleanup.

## 4. Resource lifetime and compatibility

Pooled instances cannot be assumed to preserve per-request library pools or clear secrets automatically. Simplest safe baseline: per-invocation Store or scoped reused instance only where reset/tenant isolation proven. Guest socket/HTTP body/future handles live within Store; no serializing resources as persistent numeric IDs. Managed service logical operation IDs can survive across continuations, reauthorize every rehydration. Candidate runtime rollout must preserve existing active ABI and pinned generations or drain; document version compatibility and behavior for unsupported imports.

### Test-only conformance fixtures

Minimal components exercising direct outbound HTTP, TCP byte exchange (Redis RESP and PostgreSQL protocol through compatible fixture or library), DNS, poll/streams, denied/oversize transfer, cancellation and async operation. Use test component packaging, not new language SDK. Validate artifact imports/exports with pinned wasm-tools or actual runtime validation. If using a raw PostgreSQL fixture, distinguish protocol interoperability from actual third-party driver support. Include at least one real supported compatible guest DB/Redis library test where feasible; if unavailable, explicitly report supported networking only, not full library compatibility.
