# KSIP — a Rust + WebAssembly SIP application server

**Architecture and implementation specification · Draft 0.1 · 17 December 2026**

Working name: **KSIP** (previously called Kamailio-Rust in the discussion). This is a proposed independent SIP engine inspired by Kamailio, not a claim of a port, feature parity, affiliation or an existing implementation. The package is designed to be handed to Codex as a repository blueprint. It intentionally contains no production credentials, live destinations, or copied Kamailio code.

## The idea

Write normal Go, Rust, C#, C/C++ or another supported language. Compile routing into a WebAssembly component. Load it into a Rust-native SIP server. Use TOML solely for configuration data, a versioned WIT contract for host/guest communication, and thin idiomatic SDKs for each language. The native engine retains transport, transactions, timers, state and protocol correctness. Replace the routing component without restarting the server; pin in-flight work to a deployment generation and allow fallback only before unsafe side effects.

![System overview](diagrams/01-system.svg)

## Reading order

| File | Purpose |
|---|---|
| [00 — Codex instructions](AGENTS.md) | Implementation rules, first task and quality gates |
| [01 — Architecture](docs/01-architecture.md) | Boundaries, SIP kernel, subsystems and module replacement |
| [02 — WASM and SDK](docs/02-wasm-sdk.md) | Runtime, WIT contract, event dispatch, SDKs and portability |
| [03 — Configuration](docs/03-configuration.md) | TOML, typed snapshots, validation, services, secrets |
| [04 — State, async and effects](docs/04-state-async-effects.md) | Concurrency, cancellation, state, commit semantics |
| [05 — Lifecycle and fallback](docs/05-lifecycle-fallback.md) | Hot swap, rollback, canaries, native recovery |
| [06 — Security and operations](docs/06-security-operations.md) | Sandbox, quotas, deployment, performance, observability |
| [07 — Implementation roadmap](docs/07-roadmap.md) | Phased tasks, dependencies, acceptance gates |
| [08 — Testing and lab](docs/08-testing.md) | Docker Compose design, SIPp, Asterisk, differential tests |
| [09 — Migration and feature parity](docs/09-migration.md) | Map real-world ASBC functionality to new architecture |
| [10 — Decision records and references](docs/10-decisions-references.md) | Decisions, open questions, upstream sources |
| [WIT draft](wit/router.wit) | Proposed v0.1 wire contract for the initial vertical slice |
| [Examples](examples/README.md) | TOML, manifest, schema, lab blueprint and expected SDK shape |
| [Diagram index](diagrams/README.md) | Portable SVG/PNG illustrations and editable Graphviz files |

## How to use with Codex

Extract this archive into a new repository, or copy it under a `spec/` directory. Ask Codex to read `AGENTS.md`, the architecture and roadmap, and implement **only the first incomplete phase**. Make each phase a reviewable commit with build commands, tests, evidence, and remaining gaps. Do not ask it to write an entire production SIP stack in a single pass.

The examples are **design fixtures**, not executable deliverables. WIT has not been compiled with a component toolchain in this environment; Compose references a future KSIP image and intentionally requires implementation. The architecture has not been benchmarked or SIP-tested. All numerical budgets are provisional targets, not measurements. No version of a live router is included.
