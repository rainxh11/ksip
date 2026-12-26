#!/bin/sh
set -eu
: "${CARGO_TARGET_DIR:?target directory required}"
: "${KSIP_PARKING_GENERATION_OUTPUT:?output directory required}"
mkdir -p "$KSIP_PARKING_GENERATION_OUTPUT"
# Stage the combined test world outside the checkout. The public WIT is unchanged.
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT HUP INT TERM
mkdir -p "$stage/lab/parking" "$stage/wit/deferred/deps/routing"
cp -R lab/parking/generation-guest "$stage/lab/parking/"
cp wit/router.wit "$stage/wit/deferred/deps/routing/router.wit"
cp wit/deferred/policy.wit "$stage/wit/deferred/policy.wit"
cat >> "$stage/wit/deferred/policy.wit" <<'WIT'

world combined {
    include ksip:routing/router@0.1.0;
    export policy;
}
WIT
for mode in allow deny deny-inbound trap-inbound typed-allow typed-deny typed-trap typed-oversize typed-schema typed-reject typed-registration-only typed-fork-allow typed-fork-deny typed-fork-trap typed-live-allow typed-live-deny typed-live-trap typed-mismatch; do
  case "$mode" in
    typed-fork-allow) sed -i '/world combined {/,/^}/ { /    export policy;/a\    export late-fork;
    }' "$stage/wit/deferred/policy.wit" ;;
    typed-live-allow) sed -i '/world combined {/,/^}/ { /    export late-fork;/a\    export live-fork;
    }' "$stage/wit/deferred/policy.wit" ;;
    typed-mismatch) sed -i '/world combined {/,/^}/ { /    export late-fork;/d; /    export live-fork;/d; }' "$stage/wit/deferred/policy.wit" ;;
  esac
  # This last, deliberately incompatible guest exports the expected names
  # but gives resume an extra result variant. Change only the temporary WIT.
  if [ "$mode" = typed-mismatch ]; then
    sed -i 's/enum resolution { append, deny }/enum resolution { append, deny, unknown }/' "$stage/wit/deferred/policy.wit"
    grep -q 'deny, unknown' "$stage/wit/deferred/policy.wit"
  fi
  case "$mode" in
    typed-*) manifest="$stage/lab/parking/generation-guest/Cargo.toml" ;;
    *) manifest=lab/parking/generation-guest/Cargo.toml ;;
  esac
  KSIP_PARKING_POLICY_MODE=$mode forge build --offline --locked \
    --manifest-path "$manifest" --target wasm32-unknown-unknown --release
  wasm-tools component new "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ksip_ws_policy_test_guest.wasm" \
    -o "$KSIP_PARKING_GENERATION_OUTPUT/$mode.wasm"
  wasm-tools validate --features component-model "$KSIP_PARKING_GENERATION_OUTPUT/$mode.wasm"
done
