# 02 — WebAssembly runtime, host ABI and language SDKs

## 1. The glue

Use a WebAssembly **component**, not an arbitrary browser-oriented core module. The Component Model canonical ABI describes how values, records, variants, resources and errors cross the language boundary. WIT defines the contract. Wasmtime embeds the compiled component in Rust, resolves imports to native host functions, and invokes typed guest exports. No network RPC, JSON per SIP field, or bespoke pointer protocol. Canonical ABI transfers/copies data as needed; this is not zero-copy by default.

![Host/guest boundary](../diagrams/02-abi.svg)

Target a conservative WASI 0.2-compatible synchronous component interface for the first release. This is a deliberate portability decision, not a statement that newer async interfaces do not exist. Provide portable explicit continuations for I/O; evaluate native component async support when the language matrix is verified. Import only required WASI facilities (clock/random if approved, bounded logging, etc.). No default filesystem preopens, inherited environment, stdin, or raw network. A component compiled for a different WASI version needs a verified adapter or must be rejected.

## 2. Contract design

Namespace `ksip:routing@0.1.0`; stable v1 after real implementations and compatibility tests. See `../wit/router.wit` for a proposed small initial world. The complete product will extend it in stages. Host bindings generated with Wasmtime component bindgen; guest bindings generated via pinned compatible WIT tools. Treat WIT as a versioned public API, not generated from arbitrary Rust structs. Do not serialize native memory layout or expose pointers. Define ownership, lifetimes, error semantics, limits and units independently of the SDK.

### Interface catalog (target)

| API | Semantics |
|---|---|
| messages | Request/response resources; method, URI, headers, body bytes, source/destination/transport; staged mutation |
| actions | Relay/fork to structured target, reply, drop where legal, record-route, suspend, continue; terminal choice exactly once |
| transactions | Stable opaque ID, current branch and phase, revision, cancellation, deadline, scoped state |
| dialogs | Stable IDs including tags/direction; route-set read and scoped state |
| registrar | AoR contact lookup, candidate update/delete, expiry, flow metadata; staged writes |
| config | Immutable application snapshot and generation metadata |
| state | Typed-by-SDK bytes, TTL, CAS, bounded atomic operations |
| services | Named HTTP/SQL/Redis/DNS/media capabilities; initiate and cancel operation |
| crypto | Named key signing/verification, random/nonces subject to quota |
| timers | Schedule, cancel, deliver timers with stable ID |
| observability | Structured log events and bounded metrics |
| runtime | Capability and deadline information; versioned error codes |

### Value and resource rules

- Use typed method/status/transport values where appropriate, with extension-friendly SIP method representation. Header names case-insensitive; repeated headers and order preserved. Header values and bodies may need byte representation; reject invalid UTF-8 when requesting a text view rather than silently corrupting bytes. URIs validated by host; URI setters distinguish Request-URI from next hop.
- WIT resources for request/context handles; borrowed per invocation. Host resource table maps opaque handles to native objects and validates generation, invocation epoch, scope and permissions on every call. No handle or native reference stored in guest globals. Stable opaque IDs may be retained as data; re-acquire authorized resource via host in later callbacks.
- Bulk accessors for frequently accessed fields reduce boundary crossings. Never clone body unless requested; enforce aggregate return-size cap. Every host call charges resource budget, including allocations and copies. Preserve malformed-input errors and explicit absence vs empty fields.
- Structured errors: invalid input, invalid phase, unauthorized, stale resource, conflict, limit exceeded, unavailable, timeout, cancelled, unsupported. Distinguish business return (`reply 403`), ordinary domain error (lookup missing), guest-declared failure and runtime trap. Do not use exceptions as business flow across ABI.
- Mutations change an invocation-private overlay; subsequent reads observe the overlay. Relay/reply decisions are staged; native host checks all actions together. A guest export returns `result<decision, error>`; no host sends a SIP message before commit except protocol-generated actions independent of the guest.
- Guest-visible error messages bounded and sanitized. Returned errors have a stable machine code; SDK adds local diagnostic context. Do not expose DB credentials, OS paths, or raw stack traces in SIP replies.

## 3. Runtime lifecycle and invocation

1. Verify signed package, size, content digest, WIT compatibility and import list before compilation. A compiled cache is trusted local output keyed by source digest, target, Wasmtime version, compiler flags and ABI; never deserialize arbitrary compiled blobs supplied by guests.
2. Compile in a bounded control-plane pool. Build linker with only approved host imports. Pre-instantiate definitions where supported; initialize and warm a bounded pool. Initialization is deterministic and read-only with respect to live SIP effects. Validate typed config and return errors before activation.
3. Match ingress transaction first. Select generation, take snapshot of native context/revision/deadline, acquire instance with bounded wait. Assign invocation-specific resource table and overlay; call the appropriate export.
4. On success, check returned decision and journal, validate phase/permissions/revision; commit via native scheduler. On trap, timeout, malformed result or invalid action, discard staged effects and poison instance. Eligibility for fallback is defined in chapter 05.
5. Clear resource handles and per-invocation host data. Release instance only if clean and isolation contract satisfied. Reuse retains guest globals/memory: require stateless authoritative semantics, do not mix tenants or generations; prefer fresh instances from pre-instantiated definitions for high isolation, compare with pooling in benchmarks. Reused instances may hold immutable config and safe caches, never authoritative transaction state.

### Runtime budgets

Wasmtime engine shared across generations, Store/instance owned exclusively by invocation (unless later verified concurrency is explicitly enabled). Bound pool size, memory, tables, component size, stack, fuel/epoch deadline, host calls, bytes copied, effects and wall-clock deadlines. Fuel counts instructions; epoch interruptions bound long-running guest work when driven externally. Neither is sufficient for a host call stuck in I/O: host services need independent timeout/cancellation. Ensure Tokio executor keeps making progress during CPU-bound guests. No lock across await or guest call. On trap discard instance; queue replacement asynchronously with pool cap. If capacity exhausted, reject new work safely and preserve existing protocol machinery.

## 4. Export/event model

Use a small required world and SDK defaults for optional handlers. Required WIT exports cannot just be absent: SDK implements default no-op/unsupported behavior for events it does not handle; compatibility checked at activation. For first slice use `initialize`, `on-request`, `on-event`; later separate typed exports if needed.

| Event | Native event data and rules |
|---|---|
| init/config validation | application config bytes, generation, allowed capabilities; no live mutation |
| request | parsed resource, transaction ID, listener, direction, revision; only new application-relevant requests |
| response | response + branch ID; permitted header changes and policy, native response aggregation |
| branch | branch candidate; destination and permitted message changes before send |
| failure/timeout | reason, branch status, remaining candidates; cannot undo committed sends |
| cancel | native cancellation has already invalidated pending work; notification only |
| registration/dialog | state event, stable ID; delivery policy documented |
| io-complete/timer | opaque operation ID, typed result, continuation bytes, expected revision |
| shutdown | best-effort bounded cleanup; never sole mechanism to release resources |

Handle duplicate callback delivery using native event IDs and state revisions. Do not allow reentrant guest calls from a host import into the same Store. SIP retransmissions are native transaction events, not fresh application invocations. Event data are snapshots; callbacks may not observe later concurrent mutations until revalidation.

## 5. Thin SDK design

![SDK generation](../diagrams/04-sdk.svg)

Three layers: generated raw bindings (never edit manually), thin idiomatic wrappers, and tooling/test utilities. Publish WIT package and SDK versions together. Wrappers expose `Request`, `Context`, `Reply`, `Relay`, `Registrar`, `Services`, `Config`, `State`, `Logger`. Prefer ordinary language control flow and errors, not fluent AST builders or stringly function names. Include helper libraries for URI parsing, SIP status/method constants, HTTP JSON, digest utilities, mocks, schema generation/validation, and versioned serialization. No business logic in common SDK; no mandatory custom framework for guest code.

Example (illustrative API, not compilable until SDK exists):

```go
func OnRequest(ctx *sip.Context) (sip.Decision, error) {
    req := ctx.Request()
    switch req.Method() {
    case sip.INVITE:
        contacts, err := ctx.Registrar().Lookup(req.URI())
        if err != nil { return sip.Decision{}, err }
        if len(contacts) == 0 { return sip.Reply(sip.NotFound), nil }
        return sip.Relay(contacts[0].Target), nil
    case sip.OPTIONS:
        return sip.Reply(sip.OK), nil
    default:
        return sip.Reply(sip.MethodNotAllowed), nil
    }
}
```

Rust wrapper uses `Result`, enums and borrowing. Go uses errors, structs and ordinary functions; C# uses records and interface wrappers; C uses generated functions with explicit ownership and cleanup. All support typed initialization, guest version and ABI test fixtures. SDK unit tests run natively against a fake host, then actual compiled components run against Wasmtime. Native unit tests cannot validate ABI/resource lifetime; both suites required.

### Toolchain support policy

| Language | Direction | Status for this project |
|---|---|---|
| Rust | wasm32-wasip2 or supported component build, wit-bindgen | Tier 1, prove first |
| Go | TinyGo WASI 0.2 first; evaluate standard Go component tooling separately | Tier 1 after spike |
| C/C++ | WASI SDK and C bindings, componentize/adapt as appropriate | Tier 2 |
| C# | .NET component tooling | Tier 2 after validation |
| JS/TS | Jco/componentize-js; TS transpile first | Experimental |
| Python | componentize-py | Experimental; runtime footprint |
| Java/Zig/Roc | compatible component tooling/adapters | Experimental |

A language that compiles to WASM is not automatically compatible. Native C libraries, OS threads, dynamic loading, filesystem, sockets, exceptions, GC, reflection and async support vary. Maintain build matrix with compiler/binding generator/runtime versions, import inventory, initialization time, component size, peak memory and conformance results. Reject unsupported imports explicitly. A future core-WASM C ABI adapter is optional, not part of initial architecture.

## 6. Compatibility and conformance

Use explicit WIT package versions; incompatible signature changes require new world/version and host adapter or rejection. Even adding enum cases or changing a record can break generated bindings; prove compatibility instead of assuming semver is enough. Runtime supports a documented set of worlds; no automatic translation of unknown interfaces. ABI fixtures exercise options, errors, byte arrays, repeated headers, resource ownership, stale handles, invalid input, bulk reads, generation IDs and cancellation. Cross-language components must produce identical semantic results for a corpus of requests. Measure overhead of boundary calls and snapshots, not merely raw Wasm arithmetic.
