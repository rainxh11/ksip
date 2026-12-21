#!/bin/sh
set -eu
cd /work/sdks/go
test -z "$(gofmt -l sip cmd)"
go mod verify
go test ./sip
rm -rf gen
wit-bindgen-go generate --world router --out gen /work/wit
mkdir -p /work/artifacts
tinygo build -target=wasm-unknown -panic=trap -tags=ksip_test -o /tmp/ksip-go-core.wasm ./cmd/example
wasm-tools component embed /work/wit /tmp/ksip-go-core.wasm -w router -o /tmp/ksip-go-embedded.wasm
wasm-tools component new /tmp/ksip-go-embedded.wasm -o /work/artifacts/go.wasm
wasm-tools validate --features component-model /work/artifacts/go.wasm
wasm-tools component wit /work/artifacts/go.wasm
