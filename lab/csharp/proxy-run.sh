#!/bin/sh
# Invoke from the repository root on a Linux Docker host.
set -eu
: "${KSIP_CSHARP_SERVER_IMAGE:?set KSIP_CSHARP_SERVER_IMAGE to the built server image}"
: "${KSIP_CSHARP_PROXY_COMPONENT:?set KSIP_CSHARP_PROXY_COMPONENT to an absolute component path}"
case "$KSIP_CSHARP_PROXY_COMPONENT" in /*) ;; *) echo 'component path must be absolute' >&2; exit 1;; esac
[ -f "$KSIP_CSHARP_PROXY_COMPONENT" ] || { echo 'component file not found' >&2; exit 1; }
KSIP_CSHARP_LAB_ROOT=$(pwd)
export KSIP_CSHARP_LAB_ROOT KSIP_CSHARP_SERVER_IMAGE KSIP_CSHARP_PROXY_COMPONENT

for target in a b group; do
  (
    export LAB_TARGET="$target"
    if [ "$target" = b ]; then KSIP_CSHARP_ASTERISK_CONFIG=proxy-asterisk-b.toml; else KSIP_CSHARP_ASTERISK_CONFIG=proxy-asterisk.toml; fi
    export KSIP_CSHARP_ASTERISK_CONFIG
    mkdir -p "artifacts/csharp-proxy/$target"
    compose() { docker compose -p "ksip-csharp-proxy-$target" -f lab/asterisk/compose.yml -f lab/csharp/proxy-asterisk-compose.yml "$@"; }
    cleanup() {
      status=$?
      trap - EXIT
      compose logs --no-color > "artifacts/csharp-proxy/$target/containers.log" 2>&1 || true
      compose down --volumes --remove-orphans >> "artifacts/csharp-proxy/$target/containers.log" 2>&1 || true
      exit "$status"
    }
    trap cleanup EXIT
    compose up -d --build ksip capture-a capture-b
    if [ "$target" = a ]; then
      compose up -d --build capture-ingress
    fi
    compose up --build --no-deps --abort-on-container-exit --exit-code-from probe probe
    if [ "$target" = a ]; then
      compose up -d --build --no-deps deny
      deny_id=$(compose ps -aq deny)
      deny_status=$(docker wait "$deny_id")
      compose logs --no-color deny > "artifacts/csharp-proxy/$target/deny-output.txt" 2>&1
      [ "$deny_status" = 0 ] || { echo "untrusted ingress check failed (exit $deny_status)" >&2; exit 1; }
    fi
  )
done
(
  mkdir -p artifacts/csharp-proxy/fork
  compose() { docker compose -p ksip-csharp-proxy-fork -f lab/faults/fork-compose.yml -f lab/csharp/proxy-fork-compose.yml "$@"; }
  cleanup() {
    status=$?
    trap - EXIT
    compose logs --no-color > artifacts/csharp-proxy/fork/containers.log 2>&1 || true
    compose down --volumes --remove-orphans >> artifacts/csharp-proxy/fork/containers.log 2>&1 || true
    exit "$status"
  }
  trap cleanup EXIT
  compose up -d --build ksip peer-a peer-b
  compose up --build --no-deps --abort-on-container-exit --exit-code-from probe probe
)
