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

The build script enables the test-only `test-trap` feature for the phase-zero
fixture: `TRAP` executes an unreachable instruction. Build without that feature
for a component without this deliberate trap. This sample is not a general SIP
routing SDK or a production policy.
