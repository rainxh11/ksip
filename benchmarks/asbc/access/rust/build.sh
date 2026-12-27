#!/bin/sh
# Stage the Rust SDK and the existing deferred interfaces in a disposable tree.
set -eu
root=/tmp/edge
mkdir -p "$root/sdks/rust/src" "$root/wit/deferred/deps/routing"
cp sdks/rust/Cargo.toml sdks/rust/Cargo.lock "$root/sdks/rust/"
cp wit/router.wit "$root/wit/deferred/deps/routing/"
cp wit/deferred/policy.wit "$root/wit/deferred/"
cat >> "$root/wit/deferred/policy.wit" <<'WIT'

world combined {
    include ksip:routing/router@0.1.0;
    export policy;
    export late-fork;
    export live-fork;
}
WIT
src="$root/sdks/rust/src"
cp benchmarks/asbc/access/rust/policy.rs "$src/policy.rs"
# Replace only the SDK's Wasm entry module. Keep the SDK decision types.
sed '/^#\[cfg(target_arch = "wasm32")\]$/,$d' sdks/rust/src/lib.rs > "$src/lib.rs"
grep -q 'pub enum LabDecision' "$src/lib.rs"
printf '\nmod policy;\nmod component;\n' >> "$src/lib.rs"
cp lab/ws-upstream-policy/guest/build.rs "$root/sdks/rust/"
cp benchmarks/asbc/access/rust/component.rs lab/ws-upstream-policy/guest/src/deferred.rs "$src/"
export KSIP_WS_POLICY_TARGET=127.0.0.1:5090 KSIP_WS_DEFERRED=1 KSIP_WS_LATE_FORK=1 KSIP_WS_LIVE_FORK=1
export CARGO_TARGET_DIR=/tmp/access-target
cd "$root/sdks/rust"
forge build --offline --locked --release --target wasm32-unknown-unknown --features proxy-lab
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_rust_router.wasm" -o /out/rust.wasm
wasm-tools validate --features component-model /out/rust.wasm
