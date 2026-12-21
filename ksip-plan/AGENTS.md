# Codex implementation contract

## Mission
Build an independent, stateful SIP proxy and registrar with Rust as the native host and WebAssembly Component Model routing applications. Provide real source-language SDKs, not an AST builder, fluent pseudo-language, interpreter, or Lua transpiler. Implement a restricted vertical slice first and make unsupported features fail explicitly.

## Non-negotiable invariants

1. Native host owns sockets, SIP parsing and serialization, protocol state, transaction matching, retransmission timers, branch aggregation, dialog routing metadata and registration lifetime.
2. Routing guest uses ordinary source language control flow. WIT is the ABI, not a routing DSL. TOML contains data only. No executable expressions, preprocessors or YAML tags.
3. No runtime native plugin loader, arbitrary native FFI, unrestricted guest sockets or filesystem. Native services are statically linked capability implementations. The guest can link portable dependencies.
4. Each invocation gets scoped resources; no use after return, no raw pointers crossing boundary. Every operation checks permissions, scope, deadlines and cancellation.
5. Stage mutations and effects; validate and commit once. Do not replay an event after an external effect may have happened. Never claim exactly-once network delivery.
6. Pin transaction and pending operation to immutable routing/config generations. Do not route a retransmission or a CANCEL to a random newer version.
7. Fallback only on explicit eligible runtime failures, before committed effects and with equivalent security policy. Never treat 403/404 or an application denial as a crash. Fail closed when uncertain.
8. Never hold a transaction lock across guest execution or external I/O. Per-transaction events are ordered and commit uses revision checks. Preserve protocol-required ACK/CANCEL behavior independently of guest failure.
9. All inputs untrusted; parse limits, no injection, bounded queues, timeouts, sandbox caps, safe defaults, no secrets in logs/config fixtures. No implicit open relay.
10. No production readiness claims without measured evidence and coverage. No copying GPL source into an independent permissively licensed project without a deliberate legal decision.

## Working process

- Read README and relevant design chapter; identify the phase and dependencies in `docs/07-roadmap.md`.
- Inspect existing repository, toolchain and upstream APIs. Choose and lock compatible Rust/Wasmtime/WIT tools; record versions and build commands. Do not guess API names or use floating `latest` tags.
- Write a short implementation note: affected crates, invariants, test cases, risks. Implement smallest complete vertical slice, with negative tests before adding features.
- Run format, lint, unit and applicable integration checks. Keep failures visible; fix causes, not tests. Do not skip tests or introduce stubs that falsely report success.
- Update `STATUS.md` with commands, exit codes, test counts, known gaps, and next phase. Preserve original specification; record deviations as ADRs.

## First task prompt (copy/paste)

> Read AGENTS.md, README.md, docs/01-architecture.md, docs/02-wasm-sdk.md, docs/07-roadmap.md and docs/08-testing.md. Initialize a Rust workspace with locked dependencies, CI and phase 0/1 test scaffolding. Decide and document a SIP parser approach, implement bounded message parsing/serialization and UDP listener with a native local OPTIONS health response. Do not implement full SIP transaction behavior yet. Then add a minimal Wasmtime Component Model spike using the proposed WIT contract (revise it if validation requires it), a Rust guest and a TinyGo guest compiled into real components. Demonstrate both guests process the same test event using real native language control flow. Report exact commands, passing/failing tests, toolchain versions and remaining work. Do not move to the next phase until this gate passes.

## Quality gate (every PR)

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- Validate WIT and compiled components using the pinned component toolchain; run ABI conformance test for every supported SDK.
- Run configuration schema, invalid-input and capability tests; run the current phase's SIPp integration suite in CI with timeouts and logs.
- Audit public API documentation, dependency licenses and lockfiles; keep reproducible sample builds.
- Test both success and failure cases, including resource cleanup and concurrency races. Record benchmark methodology if changing a hot path.

## Definition of done for the initial product

Not feature parity: a reproducible lab with SIPp, KSIP, two Asterisk servers; REGISTER with local contact state, stateful INVITE/ACK/BYE/CANCEL, upstream failure, authenticated/authorized forwarding, independent Rust and Go routing components, config-only TOML, safe hot swap while a call is active, trap fallback before effects, and fault recovery after a committed effect. Packet captures and automated assertions demonstrate expected behavior. Advanced ASBC parity is a later milestone.
