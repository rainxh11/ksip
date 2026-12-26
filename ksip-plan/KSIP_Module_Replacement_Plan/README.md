# KSIP: Kamailio module replacement plan

**Status:** Proposed architecture and implementation specification, not implemented software.
**Scope:** Native Rust SIP server + WebAssembly routing components + data-only TOML/YAML configuration.
**Audience:** Maintainers and coding agents implementing KSIP.

## Goal

Replace the runtime-loadable Kamailio module ecosystem with cohesive, statically linked Rust subsystems and a stable, capability-oriented WebAssembly host contract. Preserve the functionality needed by a SIP proxy, registrar, and access SBC without reproducing the Kamailio scripting language, pseudo-variable model, or module loader.

The Rust host owns protocol correctness, transport, transaction/branch/dialog lifetimes, shared mutable state, resource limits, I/O, and recovery. The guest owns routing decisions, number transformations, authorization policies, carrier selection, and business logic. Existing specialized infrastructure (RTPEngine, Asterisk, databases, brokers, billing, presence or IMS services) should remain external when that is materially simpler.

**Language SDK scope:** This package specifies only the language-neutral WIT contract and host execution model. No Go, C#, Python, JavaScript, C++, or other language-specific SDK project, bindings generator integration for a particular language, or language-specific routing example is to be added as part of this plan. Existing SDK efforts are not rewritten or removed. A minimal conformance test component may be produced by the implementation team solely to exercise the ABI.

## Contents and reading order

| File | Purpose |
|---|---|
| [AGENTS.md](AGENTS.md) | Concrete implementation instructions and non-negotiable invariants for Codex. |
| [01-architecture.md](01-architecture.md) | Host subsystems, ownership, diagrams, request lifecycle, boundaries. |
| [02-module-catalog.md](02-module-catalog.md) | Detailed migration map for common Kamailio modules, grouped by concern. |
| [03-host-contract.md](03-host-contract.md) | WIT and capability surfaces, resources, events, error model, side effects. |
| [04-deferred-transactions.md](04-deferred-transactions.md) | TSILO, late forking, push, timers, and race-safe deferred transactions. |
| [05-state-and-clustering.md](05-state-and-clustering.md) | State lifetimes, HTABLE/AVP replacement, persistence, cluster affinity. |
| [06-routing-and-media.md](06-routing-and-media.md) | Dispatcher, registrar, NAT, RTPEngine, topology, auth and routing examples. |
| [07-configuration-and-reload.md](07-configuration-and-reload.md) | Configuration schema, sample TOML, generation-safe reload, fallback. |
| [08-external-services.md](08-external-services.md) | Database, network, events, accounting, presence and other adapters. |
| [09-implementation-roadmap.md](09-implementation-roadmap.md) | Dependencies, delivery milestones, backlog, acceptance gates. |
| [10-testing-plan.md](10-testing-plan.md) | Test matrix, Docker Compose lab design, SIPp scenarios, failure testing. |
| [11-observability-and-operations.md](11-observability-and-operations.md) | Security boundaries, administration, logging, deployment, operations. |
| [12-references-and-open-decisions.md](12-references-and-open-decisions.md) | Source pointers, design assumptions, unresolved choices. |

## Classification

- **CORE:** native Rust protocol or infrastructure service, independent of the guest.
- **WASM:** pure application logic or WASM-compatible library; no corresponding dedicated native service required.
- **HYBRID:** Rust owns state / I/O / correctness, WASM chooses policy.
- **EXTERNAL:** specialized external service, reached via a controlled adapter.
- **REMOVE:** functionality made obsolete by native language and typed ABI; preserve meaningful behavior if needed.

## Delivery boundary

This is a specification ZIP, not a compilable KSIP repository. WIT interface names, TOML keys, and pseudocode are proposals. The integration lab and test cases are implementation requirements; this archive does not claim those tests have run. Support targets should be selected based on the existing KSIP repository and migration needs; module tables are semantic mappings, not claims of drop-in parity.

Read the implementation instructions first, then work through milestone gates. Do not expand into full IMS, an RTP media engine, or new programming-language SDKs until separately requested.
