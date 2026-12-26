# Phase-zero Rust component

The sample implements the versioned `wit/router.wit` world with generated
`wit-bindgen` bindings. `Request` is a small mockable boundary and `route_request`
is ordinary Rust. Native tests do not exercise the component ABI. The native
host owns validation and effects.

Build the root `ksip-dev:0.2.2` image first, then on Linux x86-64:

```sh
docker build -f sdks/rust/Dockerfile -t ksip-rust-sdk:0.1.0 .
docker run --rm -v "$PWD:/workspace" -w /workspace ksip-rust-sdk:0.1.0 sh sdks/rust/build.sh
docker run --rm -v "$PWD:/workspace" -w /workspace ksip-rust-sdk:0.1.0 sh -c 'forge test --manifest-path sdks/rust/Cargo.toml --locked'
```

The component uses the `wasm32-unknown-unknown` target and wasm-tools 1.240.0,
whose binary archive is SHA-256 pinned in the SDK image. Inspection with
`wasm-tools component wit artifacts/rust.wasm` shows only `ksip:routing/types`
and `ksip:routing/host` imports, with no WASI interfaces.

The build script creates `artifacts/rust-production.wasm` without fixture methods
and `artifacts/rust.wasm` with the test-only `test-trap` feature. In the test
fixture, TRAP traps and LOOP spins until interrupted; INVALID and INJECT return
invalid responses for host validation; DENY returns 403. ECHO checks for an
X-Ksip-Test value exactly `yes`. STAGE appends X-Ksip-Stage: yes and verifies
it is visible in the invocation overlay. PROTECTED attempts a Via edit and
returns 403 on authorization denial. These methods are absent from the
production component and unknown methods there return 405. Staged edits are
host-controlled and the tests do not establish SIP transaction correctness.

The separately built `artifacts/proxy.wasm` uses the `proxy-lab` feature. It
only relays exact INVITE URIs for users 100, 101 and 102 at `sip.lab.invalid`
to their corresponding `asterisk-a.invalid` targets. It also routes exact INVITEs
for 110, 111 and 112 to `sip:110@serial.invalid`, `sip:111@parallel.invalid`
and `sip:112@redirect.invalid`.
These are logical service URIs requiring separate native authorization. OPTIONS receives 200 and
all other requests receive 403. This fixture relies on independent native host
authorization and target configuration. It does not enable fixture traps.

The separate `artifacts/location.wasm` uses `location-lab`: exactly
`INVITE sip:alice@sip.lab.invalid` and `INVITE sip:bob@sip.lab.invalid`
propose `sip:alice@location.invalid` and `sip:bob@location.invalid`
respectively, with no listener. All other requests receive 403. These names are
synthetic fixtures; guest policy does not authenticate or perform registration
lookup. The native server must independently authenticate and authorize each
caller and resolve the live contact at commit. The default build, proxy lab,
and test-trap fixture retain their existing behavior.

Run the native policy test and real host conformance in Linux Docker:

```sh
docker run --rm -v "$PWD:/workspace" -w /workspace ksip-rust-sdk:0.1.0 sh -c 'forge test --manifest-path sdks/rust/Cargo.toml --locked --features location-lab'
docker run --rm -v "$PWD:/workspace" -w /workspace ksip-dev:0.2.2 forge run --locked -p ksip-runtime --bin location_conformance -- artifacts/location.wasm artifacts/rust.wasm
```

The latter checks exact same-user proposals, denial under the default runtime
profile, invalid requests, and a Wasmtime trap from the separate fixture. It
does not test server-side authentication, contact lookup or live SIP traffic.

The test-only `failure-lab` feature builds `artifacts/failure.wasm`; it traps on
INVITE and during initialization only when test schema is 99; it must only be used in isolated failure tests. It is not enabled in the
production, proxy-lab or location-lab artifacts.

The isolated lifecycle V2 fixture `artifacts/phase5-deny.wasm` uses only the
`phase5-deny` feature (which includes proxy-lab policy). It returns a deliberate
403 for exact `INVITE sip:100@sip.lab.invalid`, while the other proxy fixture
routes remain unchanged. This denial is an application decision and must never
trigger runtime-failure fallback. The separate `failure.wasm` traps on INVITE
and is suitable for authorized failure-policy tests only. Neither lifecycle
fixture is enabled in the production artifact. Do not combine lab features.
The separate `artifacts/services.wasm` (`services-lab`) is a synthetic
continuation fixture. Exact INVITEs for users 100, 103, 106, 107 and 108 select
`route-rest`; 101 and 104 select `route-postgres`; 102 and 105 select
`route-mariadb`. Each uses an empty GET to `/route/<user>` with a 1700 ms
timeout. User 109 deliberately requests an
unknown capability to test host rejection. User 110 deliberately attempts a
second suspension after an allowed completion, to test host rejection. On
completion, the guest checks the continuation against the original request and
accepts only a 200 with exact
`allow` or `deny` bytes. The host owns authorization, deadlines, cancellation,
service I/O, generation pinning, and the final relay decision.
