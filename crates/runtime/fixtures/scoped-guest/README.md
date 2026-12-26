# Scoped event component fixture

This is a test-only component for `ksip:scoped@0.2.0`, not an SDK or a
routing application. It stages one URI and one header and returns a relay
proposal for a synthetic INVITE event. The host conformance executable checks
the staged values, native destination authorization, and event data. It does
not send SIP or commit transaction state.

Build the fixture in the pinned KSIP SDK container with Forge and wasm-tools;
run the host checks in the KSIP development container. Example from the
repository root (the two named cache volumes do not contain source):

```sh
mkdir -p artifacts
docker run --rm -v "$PWD:/work" -v ksip-registry:/cache/cargo -v ksip-scoped-guest-target:/cache/target -w /work -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target -e CARGO_BUILD_JOBS=2 ksip-rust-sdk:0.1.0 sh -c 'forge build --locked --manifest-path crates/runtime/fixtures/scoped-guest/Cargo.toml --target wasm32-unknown-unknown --release && wasm-tools component new /cache/target/wasm32-unknown-unknown/release/ksip_scoped_test_guest.wasm -o /tmp/scoped-guest.wasm && wasm-tools validate --features component-model /tmp/scoped-guest.wasm && cp /tmp/scoped-guest.wasm /work/artifacts/scoped-test.wasm'
docker run --rm -v "$PWD:/work" -v ksip-registry:/cache/cargo -v ksip-admit-target:/cache/forge-target -w /work -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 forge run --locked -p ksip-runtime --bin scoped_conformance -- artifacts/scoped-test.wasm
```

Pass a legacy component path as a second argument to `scoped_conformance` to
check that the 0.2 host rejects the legacy world; the executable always checks
that the 0.1 host rejects the 0.2 component.

`artifacts/` is ignored build output. This fixture does not establish server
integration, tenant isolation, replay safety or protocol interoperability.
