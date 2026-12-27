# KSIP working agreement

Read this file, ksip-plan/AGENTS.md, ksip-plan/README.md and the relevant chapters
of ksip-plan/docs before editing. Keep that blueprint and hypothetical-examples
unchanged as design input. Record departures in docs/adr. Work through the
acceptance gates in 07-roadmap.md in order. Start with the phase 0/1 slice
described by the plan. Never count scaffolding as an accepted feature.

## Ownership

- GPT-6.3 high orchestrates, assigns paths, reviews code and integrates evidence.
  Use up to twelve concurrent GPT-6.1 Terra high implementers. Escalate to GPT-6.1
  Sol high only for a concrete blocker. Children do not delegate.
- State scope, invariants, tests and risks before implementation. Coordinate
  shared interfaces and lockfile changes. Keep changes reviewable and commit
  each completed task separately. Stage only owned paths and preserve others'
  changes. Do not commit secrets, downloaded tools, target directories or captures.
- Orchestrator maintains STATUS.md with owner, commands, exit codes, counts,
  limitations and next gates. Report progress in a table by area with separate
  source code and acceptance percentages and totals for both. Credit reviewed
  source separately from passing, reproducible acceptance evidence.

## Product

- Independent thin Rust SIP proxy and registrar. No copied Kamailio source,
  KEMI, routing DSL, module system, native plugins or arbitrary guest I/O.
  Route with compiled WebAssembly components, versioned WIT and ordinary
  Rust, Go (TinyGo) and C# SDKs. TOML is data only.
- Keep transport, parsing, protocol correctness, timers, transactions, dialog
  metadata and registrar lifetimes native. Keep policy in guests. Enforce all
  ten invariants in ksip-plan/AGENTS.md, including scoped capabilities, bounded
  inputs and execution, safe ACK/CANCEL, generation pinning, revision checks,
  staged effects and no unsafe replay. Deny unauthorized relay by default.

## Builds and evidence

- Build, format, lint, generate bindings and run tests only in Linux Docker.
  Use [0xtlt Forge](https://github.com/0xtlt/forge) v0.2.2 for Rust builds
  and tests in place of direct Cargo commands. Use the KSIP Dockerfiles and
  KSIP image names. Keep other projects' development images out of this
  workflow. Pin compilers, dependency locks and component tools. Use multistage
  Docker builds and a small non-root Alpine runtime. No Windows build path.
- Every 30 minutes, use one GPT-6.1 Terra low agent within the twelve-agent
  limit to clean unused local KSIP Docker images and disposable lab volumes.
  Check references including stopped containers and skip active builds,
  current and rollback releases, required toolchains, persistent data and
  unrelated projects. Report space recovered. Do not overlap cleanup runs.
- Reuse the shared `ksip-cache` for compatible sequential Forge jobs.
  When isolation requires a new target volume or a one-off lab image,
  release it after the last dependent check. Keep offline dependency
  stores available. A name in a build script alone does not make a
  regenerable target volume active.
- Run the plan's quality gates through Forge and the relevant SDK tools.
  Validate real components in Wasmtime. Exercise negative cases, quotas,
  concurrency and failure recovery. Keep labs isolated with synthetic data.
- Cover varied SIPp traffic and routing decisions, two Asterisk targets,
  RTPengine, PostgreSQL, MariaDB and REST. Verify SIP over WebSocket with a
  React SIP.js test app and actual calls between two clients. Check media and
  mute, second leg after Asterisk responds, forwarding, do not disturb,
  attended and unattended transfer. Assert signaling order, media and teardown
  as applicable. Separate mocks, live interop and production readiness.
- Match the 50lab-pacs backend console layout and color palette, adapted to
  SIP operations. Keep UTC microseconds, severity and service columns, bounded
  fields, sensitive-data redaction, NO_COLOR and plain-text output support.
  Test console behavior from the real server process.

## Replacement and migration

- Follow ksip-plan/KSIP_Module_Replacement_Plan/AGENTS.md and its roadmap.
  Preserve existing SDKs. Add new capability surfaces through versioned WIT
  and native Rust. Keep milestone dependencies and record comparison failures.
- Use parallel implementation tasks with explicit interface owners. Limit
  hill climbing to one candidate for a plan behavior. Routine regression
  tests and acceptance runs remain mandatory.
- Keep the private deployment copy, local overrides, credentials, captures and
  generated evidence in its existing .cache/<project>-e2e directory, where
  <project> is the private deployment's lowercase name. Exclude this directory
  from Git and Docker build contexts. Never include that copy in a KSIP
  source distribution.
  Run the private backend stack only on the authorized VPS. Use fresh isolated
  storage, synthetic accounts and loopback tunnels for test APIs. Windows
  is permitted for the private PowerShell and headless Android test harness.
  Never treat a Kamailio-backed call as KSIP acceptance.
