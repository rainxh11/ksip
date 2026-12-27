# KSIP — Direct WASI networking and managed external services

**Status:** Codex-ready implementation plan, not implemented or tested software.  
**Target:** KSIP native Rust SIP host, Wasmtime routing components, data-only TOML/YAML, versioned language-neutral WIT and standard WASI interfaces.

## Objective

Treat KSIP as a programmable general-purpose SIP application runtime: routing components may call REST APIs, databases, Redis, brokers and custom protocols using compatible ordinary libraries. Do not force all external protocols through a bespoke KSIP adapter. Provide both (1) explicitly authorized WASI networking/HTTP and (2) optional optimized native host-managed services. Maintain native control of SIP protocol lifecycles, resource limits, routing hot-swap and failure recovery.

## Integration with prior plans

This is an additive specification to **KSIP_Module_Replacement_Plan.zip** and **KSIP_HOMER11_Integration_Plan.zip**. The previous plans remain intact. Where the earlier plan implied that arbitrary direct guest networking is categorically unavailable or all I/O needs an explicit continuation, this addendum clarifies that narrowly authorized direct outbound networking and bounded async invocations are supported. The earlier restrictions on unrestricted network, filesystem, execution, native modules and unsafe state remain in force.

No additional language-specific SDKs, guest application projects, custom DSLs or dynamically loaded native modules. Only standard WASI imports, native Rust host code, optional language-neutral WIT services, and minimal test-only ABI components. Do not remove existing SDKs.

## Documents

| File | Contents |
|---|---|
| [AGENTS.md](AGENTS.md) | Scope and mandatory implementation invariants for Codex. |
| [01-architecture.md](01-architecture.md) | Hybrid networking architecture and module mappings. |
| [02-runtime-and-abi.md](02-runtime-and-abi.md) | Wasmtime/WASI version qualification, direct runtime integration, async execution model. |
| [03-network-security.md](03-network-security.md) | DNS and destination policy, TCP/UDP, HTTP, TLS, secrets, quotas. |
| [04-managed-services.md](04-managed-services.md) | Native HTTP, SQL and Redis pools, optional adapter contracts, WIT outline. |
| [05-async-and-sip-lifecycle.md](05-async-and-sip-lifecycle.md) | Active invocation vs continuation, native transaction owner, cancellation and deadlines. |
| [06-effects-and-hot-reload.md](06-effects-and-hot-reload.md) | External side effects, fallback safety, resource ownership and generations. |
| [07-config-and-operations.md](07-config-and-operations.md) | Data-only TOML schema examples, config validation, operational rollout. |
| [08-observability-and-performance.md](08-observability-and-performance.md) | Metrics, OTel/HOMER correlation, capacity estimates and benchmark plan. |
| [09-docker-compose-lab.md](09-docker-compose-lab.md) | Asterisk, SIPp, HTTP, PostgreSQL, Redis and optional HOMER integration lab. |
| [10-roadmap-and-acceptance.md](10-roadmap-and-acceptance.md) | Phases, acceptance matrix, fault injection and definition of done. |
| [11-references-and-decisions.md](11-references-and-decisions.md) | Documentation links, decisions and qualification checklist. |

## Architectural decisions

- Default-deny outbound network; opt in by component/application/tenant and explicit destinations. Raw TCP cannot enforce SQL read-only or HTTP path-level access: enforce that at endpoint credentials or protocol broker.
- WASI HTTP/sockets are standard capability surfaces; library compatibility must be validated against real toolchains and artifact ABI. No promise every native library compiles to WASM.
- Short-lived async I/O may suspend guest execution without blocking host workers. The guest Store/instance may remain retained. Explicit native continuation for long waits, TSILO and durable-ish jobs releases guest resources.
- Managed services share host-owned pools across authorized invocations; state, secrets and connection lifetimes are independent of guest memory. Direct connections are guest-owned and cannot be transparently moved to another Store/generation.
- Direct external writes cannot be rolled back by a guest trap. Unknown outcomes must prevent blind re-execution or fallback. Native SIP effects remain staged/validated/committed as before.
- Keep core operation and sinks independent: HOMER captures real SIP via native HEP, telemetry tracks external operation timing and generation without leaking credentials or bodies.
- Templates are proposals; qualify actual Wasmtime/WASI versions, feature names, library compatibility, Compose images and implementation details before running tests.

## Handoff

Extract next to prior KSIP plans and target repository. Ask Codex to read AGENTS and all numbered documents, inventory current implementation, resolve relevant version/feature decisions, implement N0 to N4 in order, and report actual tests/limitations. The ZIP contains Markdown with proposed schemas and Compose examples; it does not contain a running server, verified guest binaries or completed integration tests.
