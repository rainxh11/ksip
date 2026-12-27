# Codex implementation instructions — KSIP external I/O

## Scope and precedence

Read the existing KSIP Module Replacement Plan, HOMER 11 addendum and repository instructions before coding. These documents amend the previous assumption about direct guest networking: authorized standard WASI sockets/HTTP are permitted, alongside optional managed native services. Do not otherwise weaken previous SIP, reload, protocol, security, or telemetry requirements. Preserve existing public configuration and ABI where possible; record migrations for necessary changes.

- Do not implement or add any language-specific SDK/new routing application projects. Existing SDKs remain untouched. Minimal ABI test fixtures are allowed, not SDK products.
- Do not implement a new configuration DSL, dynamic native module loader, custom network protocol multiplexer for every external library, or unrestricted OS access.
- Prefer existing Rust crates and existing Wasmtime feature/version support; pin tested versions and record qualification. Integrate into actual repository convention rather than copying illustrative names.
- Always treat application-level trust and network-level destination permission as separate. Default deny; never inherit the process network wholesale as an implementation shortcut.
- Standard WASI imports are supported only where the selected artifact/runtime/linker combination is proven. Don't claim arbitrary .NET/JVM/Go/native database libraries work without measured compatibility.

## Mandatory invariants

1. Rust owns SIP sockets, timers, transaction/branch/dialog/registration state, protocol correctness and resource lifetimes. A slow external service must not block ingress, retransmissions, correlated CANCEL/ACK, native timers or unrelated calls.
2. All direct and managed external I/O is bounded: in-flight calls, waiting Stores, socket handles, connection attempts, DNS, bytes, deadlines, queue/acquire time and memory. Use native async execution; no blocking sync imports on SIP workers. Cancel or isolate noninterruptible operations with documented bounded resources.
3. Permissions apply to the actual operation (connect/bind/listen/accept/send/resolve/HTTP request), concrete destination (address family/IP/port), authorized app/tenant/generation and current revocation policy. Deny unauthorized IPv4-mapped IPv6, redirects, DNS rebinding, metadata/loopback/administration and network bypass. UDP/listeners disabled in initial profile; explicit later enabling requires tests.
4. Raw TCP/UDP permissions do not prove what remote protocol/method/SQL is sent. Use least-privilege external credentials and network isolation. Managed services keep credentials in native host; direct guest secrets are guest-readable and must be scoped, short-lived where feasible, explicitly authorized and never logged.
5. Rust async suspension may retain a Store/instance and all its resources. Never reuse/mutate a suspended Store for unrelated work. Explicit continuation serializes bounded, versioned state plus authorized job/correlation into host; no raw memory/stack or Store resource handles in continuation state.
6. Native owner serializes events, including completion against CANCEL, timeout, branch answer/failure and generation switch. Revalidate at effect commit; late results cannot revive terminal transactions. Respect remaining native SIP deadline.
7. Stage local message/branch effects as before. For managed side effects, track intent/attempt/confirmed/unknown and use stable operation IDs; database/remote writes may commit despite timeout. Direct sockets/HTTP may produce irreversible or unknown effects that host cannot introspect. Mark potentially effectful access before delegation, conservatively block blind fallback after it. Do not claim atomicity across DB, HTTP, Redis and SIP. Idempotent replay only with explicitly proven semantics.
8. Hot reload pins routing generation/config for in-flight invocation or continuation; shared service pools are versioned by service identity/tenant/config/credential epoch and drain independently. Direct sockets belong to their Store and close when it is discarded; do not transfer them across stores. Current security revocation overrides pinned permissions and safely closes/drains denied work.
9. Baseline metrics and OTel are host-owned and redacted; HOMER HEP remains native SIP only. No SQL text, request bodies, credentials, URI query data or Redis values in default telemetry. Separate observed network attempt/success from business commit or SIP send.
10. Add integration tests using actual HTTP mock, PostgreSQL, Redis, Asterisk/SIPp and existing WASM ABI fixtures. Test direct and managed paths independently. Use pinned images, synthetic credentials and no real external API calls. Report test commands actually executed and failed/skipped tests; no unverified performance or library support claims.

## Workflow

1. Inventory runtime/ABI, current network imports, host I/O services, timeout and effect model; document gaps and qualified versions (N0).
2. Build direct safe HTTP and TCP/DNS with resource limits, policy tests and minimal conformance fixtures (N1).
3. Integrate bounded async native handling and optional managed services; verify SIP cancellation and hot reload (N2).
4. Add explicit continuations, recovery/effect rules, observability and lab suites (N3).
5. Optional UDP/other protocols, scale/security hardening and compatibility expansion (N4).

Follow dependency gates in 10-roadmap-and-acceptance.md. Treat unsafe capabilities as disabled until required enforcement is verified. Test incremental progress and document actual results. Never introduce a privileged unrestricted fallback just to pass a compatibility test.
