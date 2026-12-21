# KSIP implementation and acceptance

The first two labs cover the feasibility, UDP and component routing gates in
[the contract](ksip-plan/AGENTS.md). The full
[roadmap](ksip-plan/docs/07-roadmap.md) and
[test catalog](ksip-plan/docs/08-testing.md) remain in scope.

Each row has four equally weighted checkpoints, listed in order. A checkpoint
earns 25 percentage points for reviewed source and separately 25 points for
passing tests of that behavior in Linux Docker. The total is the mean across
12 rows, or completed checkpoints divided by 48. These counts measure scope
coverage, without estimating hours or production readiness. A phase requires
its full roadmap gate regardless of the percentage.

| Area | Source code | Acceptance | Checkpoints |
|---|---:|---:|---|
| Build and operations | 100% | 100% | Locked Forge workspace, non-root Alpine image, CI checks, colored console logs |
| SIP and UDP | 75% | 75% | Bounded codec, negative corpus and fuzz smoke, SIPp health lab, structured address and framing coverage |
| Component host | 100% | 100% | Typed scoped context, isolated instance and budgets, cross-language conformance, live routing and interruption |
| Rust SDK | 100% | 100% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| Go SDK | 100% | 100% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| C# SDK | 75% | 75% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| Transactions and Asterisk | 0% | 0% | INVITE and non-INVITE timers, ACK and CANCEL races, forks and aggregation, two-PBX calls and failover |
| Registration and transport | 0% | 0% | Digest and relay authorization, contacts and expiry, dialog route sets, TCP TLS and DNS |
| Configuration and lifecycle | 25% | 25% | TOML and schema, generation pinning and live swaps, safe fallback and recovery, rollback and revocation |
| Named services | 0% | 0% | PostgreSQL, MariaDB, REST, bounded continuations and cancellation |
| Browser and media | 0% | 0% | SIP.js React over WS/WSS, browser calls, RTPengine offer/answer/delete and mute, second leg after Asterisk answer |
| Call features | 0% | 0% | Forwarding, do not disturb, attended transfer, unattended transfer |
| **Total** | **47.9%** | **47.9%** | **23 source and 23 acceptance checkpoints** |

## Evidence log

Rust checks run inside ksip-dev:0.2.2 and its SDK derivative. The installer
verifies the 0xtlt/forge v0.2.2 archive. Initial bootstrap checks used an
existing development image and were repeated in KSIP containers.

| Owner | Check | Result |
|---|---|---|
| Build | `docker build --target dev -t ksip-dev:0.2.2 .` and `docker build -t ksip:phase01 .` | Exit 0. Rust 1.99.1, Forge v0.2.2, musl and WASI p2 targets. Initial health-only Alpine image runs as 10001:10001. |
| Orchestrator | `forge fmt --all -- --check`, `forge test --workspace --locked`, `forge clippy --workspace --locked --all-targets -- -D warnings` | Exit 0 with Wasmtime 48.0.12. All 15 passed, six parser, three runtime, five server unit tests and one subprocess suite. |
| SIP | `forge run --release -p ksip-sip --example parse_bench` | Exit 0. Initial parser single run, 100,000 synthetic parses in 272 ms. No throughput guarantee. |
| UDP | `docker compose -f lab/sipp/compose.yml up --build --abort-on-container-exit --exit-code-from sipp` | First run failed on line endings. Corrected runner exited 0, three OPTIONS 200 and three 483, six socket probes including ACK silence and recovery. Lab removed. |
| UDP | `forge test --locked -p ksip --test console` | Exit 0. Five process launches covered default, always, auto with piped stderr, never and NO_COLOR. Verified UTC microseconds, colors on real traffic and clean shutdown. Initial Compose stop required SIGKILL. After signal handling both SIGTERM and SIGINT exited 0. |
| Rust SDK | `forge test --locked --manifest-path sdks/rust/Cargo.toml` and `sh sdks/rust/build.sh` | Exit 0, three mock tests. Initial WASI p2 guest failed host linking on wasi:io/poll. Rebuilt for wasm32-unknown-unknown and componentized with wasm-tools. |
| TinyGo | `docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1` | Exit 0. Two native tests. Named variant fixed Go generation. wasm-unknown eliminated WASI imports. Explicit handle release fixed a live resource-lifetime failure. This target requires disposable guest instances. |
| Runtime | `forge run --locked -p ksip-runtime --bin conformance -- artifacts/rust.wasm artifacts/go.wasm` | Exit 0 on Wasmtime 48.0.12. Each guest returned 200 for OPTIONS and 405 for UNKNOWN, trapped, recovered to 200 and rejected schema 0. No WASI permissions. |
| Runtime | `forge audit` and `forge audit --lockfile sdks/rust/Cargo.lock` | Initial runtime audit failed. Updated native lock reported zero vulnerabilities and one chrono maintenance warning. Rust guest lock reported zero warnings and vulnerabilities. |
| C# | .NET 10.0.100 native mock runner in Linux Docker | Three mock checks passed. Generated C# WIT bindings alone do not count as a working component. |
| Build | Clean source archive of 870b967 | Docker builds, native suites, conformance and local SIPp passed. Build layers and dependency caches reused. |
| Build | Clean source archive of afed509, commands in README | Exit 0. Alpine x86-64 image 30,815,491 bytes, UID 10001. Both Rust and Go test and regular components rebuilt, phase 2 and fixture-exclusion conformance passed. 20/20 native lab and 42/42 routing lab cases passed. Compose cleanup exited 0. These are local runs of CI commands. |
| Orchestrator | Forge workspace format, tests, strict Clippy and audit at afed509 | All exited 0. 29 tests passed. Replaced chrono with time. Audit reported 142 packages, zero warnings and vulnerabilities. |
| Config | `forge test --locked -p ksip-config` | Exit 0. Five tests cover the fixed application schema, guest snapshot, host-only settings, bounds, symlinks and FIFOs. No general schema engine. |
| SDKs | `forge run --locked -p ksip-runtime --bin conformance -- --phase2 artifacts/rust.wasm artifacts/go.wasm` | Exit 0. Header lookup, private edit visibility, denied edits, invalid status and reason, loop and recovery passed for both. Production conformance separately verified test-only methods return 405. |
| C# | Pinned .NET AOT followed by wasi-virt and wasm-tools validation | The raw artifact was denied due to WASI imports. A composed no-WASI build hit the fuel limit during GC initialization. Higher limits in an isolated diagnostic exposed a monotonic clock requirement. |
| Runtime | `conformance --csharp artifacts/csharp-clock.wasm`, b42859a | Exit 0 in a non-root, network-disabled Alpine container with 512 MiB and two CPUs. Default rejection and five opt-in checks passed, including trap recovery and invalid initialization. Nine runtime tests passed. Only monotonic time and resolution are enabled. The separate limits of 128 MiB, 100M fuel and 500 ms are experimental. |
| Config and SIP | Forge package tests and strict Clippy, 96de131 and 394b21a | Exit 0. Eight configuration tests, eleven SIP tests. Covers restricted profiles, host-only proxy settings, Via processing, Max-Forwards and branch-specific ACK/CANCEL generation. |

## Open gates

The next gate is stateful SIPp-to-Asterisk signaling with transaction matching,
timers, ACK and cancellation behavior. The local routing lab exercises
overlapping requests but offers no guarantee that they executed concurrently.
Registration, live call features, media, browsers, data services and later
migration and hardening gates remain outstanding. The percentages cover the
listed checkpoints only. They do not express readiness for production.
