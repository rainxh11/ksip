# 11 — References and implementation decisions

## 1. Documentation anchors

Current online documentation can refer to latest/development versions; verify exact pinned runtime and dependency APIs before implementation. This plan uses standard WASI concepts and Wasmtime embedding as documented, not claiming a particular pinned version or every feature is already usable in KSIP.

| Source | Purpose |
|---|---|
| [Wasmtime Rust API](https://docs.wasmtime.dev/api/wasmtime/) | Host async execution, Component and Module embedding APIs. |
| [Wasmtime configuration](https://docs.wasmtime.dev/api/wasmtime/struct.Config.html) | Component features and feature-gated async ABI. |
| [WasiCtxBuilder documentation](https://docs.wasmtime.dev/api/wasmtime_wasi/struct.WasiCtxBuilder.html) | Network/operation checks, IP lookup, TCP/UDP controls; avoid inherit_network. |
| [WASI I/O](https://docs.wasmtime.dev/api/wasmtime_wasi_io/) | Pollables and input/output streams for Preview 2 I/O. |
| [Wasmtime WASI HTTP crate](https://docs.wasmtime.dev/api/wasmtime_wasi_http/) | Qualify actual outgoing HTTP method/handler and policy hooks. |
| [Wasmtime interrupting execution](https://docs.wasmtime.dev/examples-interrupting-wasm.html) | Fuel and epoch interruption, async yield; external I/O needs separate deadline. |
| [WebAssembly WASI](https://github.com/WebAssembly/WASI) and [release documentation](https://github.com/WebAssembly/WASI/blob/main/docs/Release.md) | Versioned standardized interfaces; archived proposals merged into WASI. |
| [WASI sockets proposal/history](https://github.com/WebAssembly/wasi-sockets) | Capability-based TCP/UDP and DNS concepts. |
| [Component Model](https://github.com/WebAssembly/component-model) | WIT, resource handles, Canonical ABI and evolving async support. |
| [PostgreSQL documentation](https://www.postgresql.org/docs/current/) | Roles, parameterized queries, statement/lock timeout, connection/session semantics. |
| [Redis ACL documentation](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) | Remote ACL commands/key patterns. |
| [OpenTelemetry OTLP](https://opentelemetry.io/docs/specs/otlp/) | Telemetry exporter and Collector contract. |
| [HOMER docs](https://sipcapture.github.io/homer/) | SIP/HEP troubleshooting; existing KSIP HOMER plan governs actual integration. |

Earlier local specifications: KSIP_Module_Replacement_Plan.zip (especially 03-host-contract, 04-deferred-transactions, 07-configuration-and-reload, 08-external-services, 10-testing-plan) and KSIP_HOMER11_Integration_Plan.zip (capture/correlation and OTel/UI). This addendum supersedes conflicting restriction only to grant scoped direct networking and bounded async execution. No previous archive is modified.

## 2. Record decisions with evidence

| Decision | Default recommendation | Evidence required |
|---|---|---|
| Wasmtime/WASI runtime baseline | Existing pinned supported WASI 0.2 where feasible; 0.3 opt-in after qualification. | Actual versions/imports/feature flags and conformance tests. |
| Direct HTTP integration | Standard WASI HTTP outgoing handler with enforced actual dial/authority/stream limits. | Pinned API and redirect/denial/timeout/failure tests. |
| Direct TCP and DNS | Default deny, concrete approved addresses/ports and restricted DNS where possible. | Actual socket_use callback behavior, DNS enforcement/rebinding tests; OS egress defense. |
| UDP | Disabled initial release. | Per-datagram/receive/listener/limit validation if enabled. |
| Guest Store | Exclusive per-invocation or proven sanitized pool. | Cancellation, resources, cross-tenant isolation and wait budget tests. |
| Async ABI | Host-async baseline; native 0.3 async component features only if qualified. | Actual guest/toolchain compatibility, no worker blocking. |
| Long wait | Native explicit defer job and fresh invocation. | Owner race/cleanup/old generation tests. |
| Direct credentials | Scoped guest-readable only when explicitly allowed; prefer managed/remote role for critical services. | Secret handling and negative data-access tests. |
| Managed drivers | Reuse matching Rust async clients for HTTP/PostgreSQL/Redis. | Actual API, timeout/cancel, pool hygiene, row/bytes, remote ACL. |
| Effect risk | Conservative marker before direct attempt; journal for managed; no blind replay. | Fault injection and actual effect counts. |
| Network policy reload | Current revocation overrides pinned policy; old privilege ceiling. | In-flight changes and generation drain tests. |
| Performance | Baseline measured under comparable workload; bounded resources and timer correctness. | Reproducible test report; no arbitrary throughput claims. |
| Additional languages | No SDKs added; only standard imports and minimal ABI fixtures. | Separate user approval for SDK work. |

## 3. Known limitations and non-goals

- A WebAssembly compilation target alone doesn't imply sockets, DNS, TLS, component imports, runtime threads, native library/DB driver or AOT compatibility. Unsupported library path should use compatible alternative or optional managed service; do not claim tested support without evidence.
- Async execution is not magic Store release. Explicit continuations release guest resources at long waits; native transaction timers remain live.
- Socket permission is address-level; encrypted protocol contents and write semantics opaque; remote authorization and isolation required.
- No universal external effect transaction, exactly-once guarantee, live Store or socket migration across host restarts. Native effect-aware recovery, idempotency and reconciliation as applicable.
- No unverified dependency/image tags, no new SDKs, no rewrite of previous plans.
- These are proposal documents and lab templates. Actual implementation, version qualification, compile tests and interoperability remain target-repository work.

## 4. Handoff

Ask Codex to analyze existing code against all numbered files and AGENTS, implement N0 and report qualification first; then add direct networking and native managed optional services, continue through phase gates with actual tests. Treat acceptance matrix as backlog and publish verified support matrix after each milestone. Do not bypass sandbox or duplicate effect safeguards for a demonstration.
