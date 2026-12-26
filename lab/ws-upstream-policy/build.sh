#!/bin/sh
set -eu
# Run in the KSIP SDK container from the repository root.
mkdir -p artifacts
output=${KSIP_WS_POLICY_OUTPUT:-artifacts/ws-upstream-policy.wasm}
case "${KSIP_WS_LIVE_FORK:-0}:${KSIP_WS_LATE_FORK:-0}:${KSIP_WS_DEFERRED:-0}" in
  0:0:0|0:0:1|0:1:1|1:1:1) ;;
  *) echo 'KSIP_WS_LIVE_FORK requires KSIP_WS_LATE_FORK=1 and KSIP_WS_DEFERRED=1; flags must be 0 or 1' >&2; exit 2 ;;
esac
case "${KSIP_WS_DEFERRED:-0}" in
  0) manifest=lab/ws-upstream-policy/guest/Cargo.toml ;;
  1)
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT HUP INT TERM
    mkdir -p "$stage/lab/ws-upstream-policy" "$stage/wit/deferred/deps/routing"
    cp -R lab/ws-upstream-policy/guest "$stage/lab/ws-upstream-policy/"
    cp wit/router.wit "$stage/wit/deferred/deps/routing/router.wit"
    cp wit/deferred/policy.wit "$stage/wit/deferred/policy.wit"
    cat >> "$stage/wit/deferred/policy.wit" <<'WIT'

world combined {
    include ksip:routing/router@0.1.0;
    export policy;
}
WIT
    if [ "${KSIP_WS_LATE_FORK:-0}" = 1 ]; then
      sed -i '/world combined {/,/^}/ { /    export policy;/a\    export late-fork;
      }' "$stage/wit/deferred/policy.wit"
    fi
    if [ "${KSIP_WS_LIVE_FORK:-0}" = 1 ]; then
      sed -i '/world combined {/,/^}/ { /    export late-fork;/a\    export live-fork;
      }' "$stage/wit/deferred/policy.wit"
    fi
    manifest="$stage/lab/ws-upstream-policy/guest/Cargo.toml" ;;
  *) echo 'KSIP_WS_DEFERRED must be 0 or 1' >&2; exit 2 ;;
esac
forge build --offline --locked --manifest-path "$manifest" --target wasm32-unknown-unknown --release
wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_ws_policy_test_guest.wasm" -o "$output"
wasm-tools validate --features component-model "$output"
