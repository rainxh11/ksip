#!/bin/sh
set -eu
cd /work/sdks/go
test -z "$(gofmt -l sip cmd)"
go mod verify
go test ./sip
go test -tags=ksip_proxy ./sip
rm -rf gen
wit-bindgen-go generate --world router --out gen /work/wit
mkdir -p /work/artifacts
validate_component() {
  wasm-tools validate --features component-model "$1"
  wasm-tools component wit "$1" > /tmp/ksip-go-component.wit
  imports=$(sed -n 's/^  import //p' /tmp/ksip-go-component.wit)
  expected=$(printf '%s\n' 'ksip:routing/types@0.1.0;' 'ksip:routing/host@0.1.0;')
  if [ "$imports" != "$expected" ]; then
    printf 'unexpected component imports in %s:\n%s\n' "$1" "$imports" >&2
    exit 1
  fi
  cat /tmp/ksip-go-component.wit
}
tinygo build -target=wasm-unknown -panic=trap -tags=ksip_test -o /tmp/ksip-go-core.wasm ./cmd/example
wasm-tools component embed /work/wit /tmp/ksip-go-core.wasm -w router -o /tmp/ksip-go-embedded.wasm
wasm-tools component new /tmp/ksip-go-embedded.wasm -o /work/artifacts/go.wasm
validate_component /work/artifacts/go.wasm
tinygo build -target=wasm-unknown -panic=trap -o /tmp/ksip-go-core.wasm ./cmd/example
wasm-tools component embed /work/wit /tmp/ksip-go-core.wasm -w router -o /tmp/ksip-go-embedded.wasm
wasm-tools component new /tmp/ksip-go-embedded.wasm -o /work/artifacts/go-production.wasm
validate_component /work/artifacts/go-production.wasm
tinygo build -target=wasm-unknown -panic=trap -tags=ksip_proxy -o /tmp/ksip-go-core.wasm ./cmd/example
wasm-tools component embed /work/wit /tmp/ksip-go-core.wasm -w router -o /tmp/ksip-go-embedded.wasm
wasm-tools component new /tmp/ksip-go-embedded.wasm -o /work/artifacts/go-proxy.wasm
validate_component /work/artifacts/go-proxy.wasm
