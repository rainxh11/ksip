# 10 — Design decisions, open questions and references

## Accepted for design draft

| ADR | Decision | Rationale / trade-off |
|---|---|---|
| 001 | Independent Rust SIP kernel, not mechanical port | Clean ownership; must earn protocol maturity and check licensing |
| 002 | Component Model + WIT + Wasmtime | Generated cross-language ABI; tooling maturity varies |
| 003 | TOML data only | Typed validation and simpler config; no scripting/preprocessor |
| 004 | Snapshot JSON at guest init | Ordinary native structs, no stringly hot-path config; numeric/schema conversion required |
| 005 | Explicit continuations first | Portable and frees guest slots; author handles continuation data |
| 006 | Host-owned SIP state and staged effects | Correctness/fallback; guests cannot arbitrary socket-write |
| 007 | Immutable generations + transaction pinning | Safe upgrades, old generation retention cost |
| 008 | Replay only precommit/verified compatible | Avoid duplicates and security downgrade; some failures need native recovery |
| 009 | Static native capabilities, no .so loader | Small coherent host API; native services still needed |
| 010 | Rust + TinyGo first | Feasible starting matrix; other languages gated by real builds |
| 011 | Proxy/registrar first, not B2BUA | Clear protocol role; advanced SBC behavior later |
| 012 | Reproducible private Compose lab | Evidence over claims; actual images and scenario scripts must be built |

## Open questions for implementation ADRs

- Parser reuse vs independent parser: license, fidelity, performance and maintenance.
- Native scheduler: actor mailboxes vs revisioned shard queues; measure contention and timer jitter.
- Transaction/dialog pinning and retention: maximum concurrent generations; explicit migration conditions.
- Guest isolation: reusable vs fresh pooled instances; process-level isolation for untrusted tenants.
- Persistence backend, replication, consistency, crash recovery, ownership and fencing.
- Authorization policy expressiveness, default fallback eligibility and operator approval model.
- Package signature scheme/key rotation, artifact storage, management API authentication.
- Exact WIT revisions and SDK build matrix; verify component async support before enabling.
- Media/topology architecture and supported SIP extensions; feature parity not automatic.
- Licensing and branding of independent implementation versus direct Kamailio port.

## Primary references

Checked architecture references on 17 December 2026. Pin exact compatible versions in implementation; online documentation evolves. These sources support concepts, not claims that this proposed system is implemented.

- [Wasmtime Rust API](https://docs.wasmtime.dev/api/wasmtime/) — embed engine, stores, runtime configuration and async integration.
- [Wasmtime component bindgen](https://docs.wasmtime.dev/api/wasmtime/component/macro.bindgen.html) — generated host bindings.
- [Wasmtime interruption](https://docs.wasmtime.dev/examples-interrupting-wasm.html) — fuel and epoch trade-offs; independent host call deadlines needed.
- [Component Model explainer](https://github.com/WebAssembly/component-model/blob/main/design/mvp/Explainer.md) and [WIT specification](https://github.com/WebAssembly/component-model/blob/main/design/mvp/WIT.md) — canonical ABI, interface definitions and resources.
- [Component Model language guides](https://component-model.bytecodealliance.org/language-support.html), [TinyGo tutorial](https://component-model.bytecodealliance.org/language-support/building-a-simple-component/tinygo.html), [WASI languages](https://wasi.dev/languages) — actual toolchain paths, not universal support guarantee.
- [RFC 3261](https://www.rfc-editor.org/info/rfc3261/) — SIP baseline; implement with subsequent updates.
- [RFC 6026](https://www.rfc-editor.org/info/rfc6026/) — INVITE 2xx transaction correction.
- [RFC 3263](https://www.rfc-editor.org/info/rfc3263/) — SIP server discovery.
- [RFC 5626](https://www.rfc-editor.org/info/rfc5626/) — client-initiated connections and flow management.
- Further protocol references to review as relevant: [RFC 3327](https://www.rfc-editor.org/info/rfc3327/) Path; [RFC 3581](https://www.rfc-editor.org/info/rfc3581/) rport; [RFC 4320](https://www.rfc-editor.org/info/rfc4320/) non-INVITE transactions; [RFC 6665](https://www.rfc-editor.org/info/rfc6665/) subscriptions; [RFC 7118](https://www.rfc-editor.org/info/rfc7118/) WebSocket; [RFC 8599](https://www.rfc-editor.org/info/rfc8599/) push; [RFC 8760](https://www.rfc-editor.org/info/rfc8760/) digest algorithms.
- [Kamailio repository](https://github.com/kamailio/kamailio) — behavioral reference and licensing review; [SIPp](https://sipp.readthedocs.io/); [Asterisk documentation](https://docs.asterisk.org/).

## Explicit limitations of this plan

The draft examples use invented SDK names, provisional schema and API, and fictional lab targets. WIT needs real toolchain validation. Compose is a topology blueprint requiring future images and fixtures; Docker is not installed in the authoring environment. No Rust engine, WASM binary, benchmark or SIP run is supplied. The project name is a working name, not checked for trademark/package availability. The diagram SVG/PNG files are rendered architecture illustrations, not runtime evidence. The spec intentionally does not incorporate private source config values or credentials.
