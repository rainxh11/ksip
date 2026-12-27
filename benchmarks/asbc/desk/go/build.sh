#!/bin/sh
set -eu
mkdir -p /tmp/work/sdks/go /tmp/work/wit
cp /source/sdks/go/go.mod /source/sdks/go/go.sum /tmp/work/sdks/go/
cp /source/wit/router.wit /tmp/work/wit/
cd /tmp/work/sdks/go
wit-bindgen-go generate --world router --out gen /tmp/work/wit
mkdir -p cmd/desk
cp /source/benchmarks/asbc/desk/go/*.go cmd/desk/
cp /source/sdks/go/cmd/example/allocator.go cmd/desk/
test -z "$(gofmt -l cmd/desk)"
go mod verify
go test ./cmd/desk
tinygo build -target=wasm-unknown -panic=trap -o /tmp/core.wasm ./cmd/desk
wasm-tools component embed /tmp/work/wit /tmp/core.wasm -w router -o /tmp/embedded.wasm
wasm-tools component new /tmp/embedded.wasm -o /out/go.wasm
wasm-tools validate --features component-model /out/go.wasm
wasm-tools component wit /out/go.wasm > /tmp/imports
imports=$(sed -n 's/^  import //p' /tmp/imports)
expected=$(printf '%s\n' 'ksip:routing/types@0.1.0;' 'ksip:routing/host@0.1.0;')
[ "$imports" = "$expected" ] || { echo "unexpected imports: $imports" >&2; exit 1; }
