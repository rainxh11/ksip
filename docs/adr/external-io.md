# Scoped external I/O for trusted proxy deployments

## N0 inventory and implementation boundary

The strict ksip:routing@0.1.0 linker rejects WASI. The C# diagnostic linker
provides a charged monotonic clock, and the scoped ABI has separate grants.
Keep these unchanged. The existing proxy has bounded native worker channels,
a 500 ms work deadline and a transaction owner which matches retransmissions,
CANCEL and ACK before dispatch. The existing services coordinator starts a
bounded HTTP adapter after committing a suspension and rechecks the pinned
generation and revision before a fresh invocation. Its three fixed read-only
adapters do not grant arbitrary TCP or pooled business credentials.

Add an opt-in external profile only for the authenticated by source, single
tenant trusted proxy. The native operator binds the tenant, deployment and
approved component digests to immutable destinations. No guest-supplied scope.
Unconfigured profiles, initialization, unsupported imports, unknown destinations
and revoked grants fail closed. Keep native relay checks and transaction timers.
Direct attempts are opaque effect risks. Preserve them through cancellation and
traps and never replay an ambiguous operation. No cross-system atomicity or
restart durability is implied.

## Runtime qualification and risks

Linux amd64, Rust 1.99.1, Forge 0.2.2, Wasmtime 48.0.12 with Cranelift,
component-model, async, runtime, std and anyhow. Use matching wasmtime-wasi,
wasmtime-wasi-io and wasmtime-wasi-http 48.0.12 Preview 2. The HTTP crate's
default-send-request feature stays off. Its send_request hook gets an absolute
URI and a streaming body. Validate the full request and dial the configured
numeric endpoint, with original hostname for TLS. No proxy or redirect traversal.
Do not use the unrestricted WASI linker. The socket address callback cannot
by itself restrict name queries or count stream bytes. Link a controlled
outbound subset using the standard Preview 2 types, bounded IO streams and
a host-pinned name table. Reject unsupported imports at pre-instantiation.

Use exclusive Stores, bounded resource tables and async imports. A waiting
Store retains its memory. A committed continuation instead releases the Store.
Test real components, unauthorized imports and targets, deadlines, quota,
resource teardown, cancellation, independent access counts, hot swap and traps.
The test fixture is a component ABI probe only. No SDK changes, Preview 1,
0.3, UDP, listeners, ambient process environment or filesystem. A working
protocol fixture does not qualify an arbitrary database driver.

The Linux Docker baseline before dependency changes ran
`forge test --offline --locked -p ksip-sip -p ksip-runtime -p ksip-transaction`
with 348 passes, zero failures and zero ignored tests. This is source-level
regression coverage. Wire and interoperability qualification are separate.

The N0 probe used `sh lab/external-services/build-guest.sh` in
`ksip-rust-sdk:0.1.0`, with Forge targeting wasm32-unknown-unknown and
wasm-tools producing and validating the component. Imports included
`wasi:http/types@0.2.12` from wasip2 2.0.2 and the existing routing ABI.
In ksip-dev:0.2.2 with the same isolated target volume,
`KSIP_EXTERNAL_COMPONENT=/cache/forge-target/guest.wasm forge test --offline --locked -p ksip-runtime --lib -- --include-ignored`
passed 25 tests, including strict rejection and an async initialization and
request using an empty HTTP fields resource. No external request was sent.
