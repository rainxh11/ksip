# Synthetic standalone CDR process lab

Run from the repository root on a Linux Docker host with the existing `ksip-dev:0.2.2`, `ksip-rust-sdk:0.1.0`, `ksip-registry` and `ksip-admit-target`. The subnet 172.29.96.0/24 must be free. The profile uses a synthetic trusted UDP endpoint and an isolated network with no host ports. It uses the real Forge-built server, the existing Rust proxy-lab WebAssembly component and a small synthetic UDP upstream; it is not Asterisk or billing acceptance. The temporary producer/ledger volume is removed at the end. No shared cache volume is removed.

Build the server and the guest from the same source revision. These commands use the previously provisioned target subtree rather than creating another target volume:

```sh
mkdir -p artifacts
docker run --rm --network none -v "$PWD:/workspace" -v ksip-registry:/cache/cargo -v ksip-admit-target:/cache/forge-target -w /workspace -e CARGO_TARGET_DIR=/cache/forge-target/p1-admin -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 forge build --offline --locked -p ksip --bin ksip
docker run --rm --network none -v "$PWD:/workspace" -v ksip-registry:/cache/cargo -v ksip-admit-target:/cache/forge-target -w /workspace -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target/p1-admin -e CARGO_BUILD_JOBS=2 ksip-rust-sdk:0.1.0 sh -c 'forge build --offline --locked --manifest-path sdks/rust/Cargo.toml --release --target wasm32-unknown-unknown --features proxy-lab && wasm-tools component new /cache/forge-target/p1-admin/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o artifacts/cdr-proxy.wasm && wasm-tools validate --features component-model artifacts/cdr-proxy.wasm && sha256sum artifacts/cdr-proxy.wasm'
export CDR_COMPONENT="$PWD/artifacts/cdr-proxy.wasm"
sha256sum "$CDR_COMPONENT"
sh lab/cdr/run.sh
sh lab/cdr/restart.sh
```

The fixture uses two record credits, sends duplicate INVITE and ACK packets, checks that a new INVITE gets 503 while the first dialog is established, and then sends and duplicates BYE. It verifies two distinct durable event IDs, one shared opaque dialog ID, the synthetic tenant, duration, and a visible capacity health log. The upstream rejects a second call. The restart fixture verifies clean shutdown and restart, establishes a dialog, kills the process, and verifies that restart fails with a reconciliation message. This does not establish that a crash cannot lose an event or that any external billing operation is idempotent.
