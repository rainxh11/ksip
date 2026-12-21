# KSIP implementation and acceptance

The first milestone is the feasibility and local UDP slice from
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
| Build and operations | 75% | 50% | Locked Forge workspace, non-root Alpine image, CI checks, colored console logs |
| SIP and UDP | 75% | 75% | Bounded codec, negative corpus and fuzz smoke, SIPp health lab, structured address and framing coverage |
| Component host | 50% | 25% | Typed scoped context, isolated instance and budgets, cross-language conformance, live routing and interruption |
| Rust SDK | 50% | 25% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| Go SDK | 0% | 0% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| C# SDK | 0% | 0% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| Transactions and Asterisk | 0% | 0% | INVITE and non-INVITE timers, ACK and CANCEL races, forks and aggregation, two-PBX calls and failover |
| Registration and transport | 0% | 0% | Digest and relay authorization, contacts and expiry, dialog route sets, TCP TLS and DNS |
| Configuration and lifecycle | 0% | 0% | TOML and schema, generation pinning and live swaps, safe fallback and recovery, rollback and revocation |
| Named services | 0% | 0% | PostgreSQL, MariaDB, REST, bounded continuations and cancellation |
| Browser and media | 0% | 0% | SIP.js React over WS/WSS, browser calls, RTPengine offer/answer/delete and mute, second leg after Asterisk answer |
| Call features | 0% | 0% | Forwarding, do not disturb, attended transfer, unattended transfer |
| **Total** | **20.8%** | **14.6%** | **10 source and 7 acceptance checkpoints** |

## Evidence log

All Rust commands below run inside ksip-dev:0.2.2. Its installer verifies
the 0xtlt/forge v0.2.2 archive. The host coordinates Docker and Git only.

| Owner | Check | Result |
|---|---|---|
| Build | `docker build --target dev -t ksip-dev:0.2.2 .` and `docker build -t ksip:phase01 .` | Exit 0. Rust 1.99.1, Forge v0.2.2, musl and WASI p2 targets. Initial health-only Alpine image runs as 10001:10001. |
| Orchestrator | `forge fmt --all -- --check`, `forge test --workspace --locked`, `forge clippy --workspace --locked --all-targets -- -D warnings` | Exit 0 on first integrated workspace. Nine tests passed, including two runtime, five parser and two responder tests. |
| SIP | `forge run --release -p ksip-sip --example parse_bench` | Exit 0. Initial parser single run, 100,000 synthetic parses in 272 ms. No throughput guarantee. |
| UDP | `docker compose -f lab/sipp/compose.yml up --build --abort-on-container-exit --exit-code-from sipp` | First run failed on line endings. Corrected runner exited 0, three OPTIONS 200 and three 483, six socket probes including ACK silence and recovery. Lab removed. |
| Rust SDK | `forge test --locked --manifest-path sdks/rust/Cargo.toml` and `sh sdks/rust/build.sh` | Exit 0, three mock tests. Initial WASI p2 guest failed host linking on wasi:io/poll. |
| TinyGo | Generated WIT bindings | Anonymous result failed to compile. Named variant fixed Go compilation. Initial WASI build required unsupported environment imports. |

## Open gates

Keep the host fail-closed. Validate two distinct components through one
Wasmtime runner including typed errors, a real trap and recovery. Repeat from
a clean checkout. The UDP listener currently answers only a local health URI.
No stateful calls, registrar, PBX, media, browser or database acceptance yet.
Later roadmap work includes migration parity, operational security review,
fault drills, load and soak tests, and release packaging.
