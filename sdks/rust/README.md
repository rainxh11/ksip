# Phase-zero Rust component

The sample implements the versioned `wit/router.wit` world with generated
`wit-bindgen` bindings. `route` is ordinary Rust and its native tests do not
exercise the component ABI. The native host owns validation and effects.

Run in the pinned Linux Docker development image from the repository root:

```sh
forge test --manifest-path sdks/rust/Cargo.toml --locked
sh sdks/rust/build.sh
```

The build script enables the test-only `test-trap` feature for the phase-zero
fixture: `TRAP` executes an unreachable instruction. Build without that feature
for a component without this deliberate trap. This sample is not a general SIP
routing SDK or a production policy.
