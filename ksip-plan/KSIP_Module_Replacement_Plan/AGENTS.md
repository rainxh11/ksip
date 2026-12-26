# Instructions for implementing the KSIP module replacement plan

## Objective and scope

Implement an event-driven Rust SIP application runtime executing WASM components using a language-neutral, versioned WIT host contract. Use data-only TOML/YAML, with no routing expressions or module-loading syntax. Replace common Kamailio module responsibilities using the catalog in this directory; implement behavior, not a compatibility reimplementation of Kamailio scripting.

- Inspect the existing repository, dependency versions, tests, configuration files, and any applicable repository instructions before making changes.
- Reuse existing architecture and host interfaces wherever compatible. Do not silently replace existing code, rename public APIs, or delete existing SDKs.
- **Do not add any language-specific SDKs or guest application projects.** Do not create an sdk/ directory for Go, .NET, C++, Python, or other languages. Keep only WIT and native Rust host implementation in scope. Build minimal test-only WASM conformance fixtures as required.
- If a migration needs functionality not present in the core, add a cohesive, reviewed capability; do not add a runtime-loadable native module system or a custom routing DSL.
- Avoid logging secrets or complete SIP bodies by default. Test credentials must be synthetic.
- Test protocols, not just mocks. Use the lab in 10-testing-plan.md and compare signaling behavior with a reference Kamailio deployment when helpful.
- Do not claim parity or success unless verified. Document gaps, blocked dependencies, and skipped tests.
- Prefer safe Rust; justify any unsafe code and constrain it behind narrow interfaces. Do not use unbounded queues or hold synchronous locks across awaits.

## Mandatory invariants

1. Host-owned SIP transactions and transport connections survive guest invocation completion, trap, resource eviction, or hot reload. Transaction IDs are opaque and cannot be forged or used outside authorized scope.
2. Incoming retransmissions, correlated CANCEL / ACK, protocol timers and branch lifecycles are handled by native protocol machinery; they must not depend on WASM re-execution.
3. No branch append after transaction termination; preserve correct forked 2xx handling, response aggregation and CANCEL behavior.
4. Deferred registrations have an atomic lookup-and-watch/recheck mechanism, deduplication, expiration, per-AoR/tenant limits, cleanup and explicit transaction owner routing.
5. Guest state is not the authoritative shared or durable state. Persist typed/versioned metadata at the host scope where required.
6. Pin transaction routing generation and config snapshot until dependent state is released. Do not unload a component referenced by any continuation or configured dialog handler.
7. Stage and validate decisions before irreversible effects where feasible. Recording a committed effect is not the same as reversing it. Fallback resumes from the committed-state journal and must not blindly resend INVITEs, debit credit, create media sessions or issue pushes.
8. Baseline parser limits, transport access restrictions, rate limits, capability checks, WASM budget enforcement, and secret access control are native.
9. Media packets never pass through the guest runtime. Use external media relay control with branch/dialog-specific cleanup. Treat timers, cancellation, and late results as races.
10. All operations use bounded resources, deterministic errors, idempotency when meaningful, and correlation identifiers. Document ordering and consistency guarantees.
11. Version the host contract; compile, validate and test candidate WASM/config generations before atomic publication. Failed deployment must preserve the active generation.
12. Unit tests, integration tests, failure injection tests, and readiness/health checks are part of each milestone's definition of done.

## Workflow

1. Inventory existing behavior and record architecture decisions.
2. Establish baseline SIP conformance and a minimal WIT contract; add tests before/alongside production code.
3. Implement the phases in 09-implementation-roadmap.md, in dependency order.
4. For each milestone, record changed files, tested scenarios, limitations, and any incompatible API or config changes.
5. Use pinned dependency/image versions in checked-in CI and lab setup. Resolve and verify actual supported versions rather than copying illustrative manifest values.
6. Preserve the user's current project conventions. Do not add unnecessary services, language SDKs, or feature work.

## Completion report

Include: milestone completed; relevant module rows covered; commands actually run and results; SIP trace/test evidence; remaining gaps and performance baselines; migration and rollback notes; next milestone. Do not call the full replacement production-ready solely because unit tests pass.
