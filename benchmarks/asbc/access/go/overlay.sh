#!/bin/sh
set -eu
mkdir -p /work/sdks/go /work/wit/deps/deferred
cp /source/sdks/go/go.mod /source/sdks/go/go.sum /work/sdks/go/
cp /source/wit/router.wit /work/wit/
cp /source/wit/deferred/policy.wit /work/wit/deps/deferred/
cat >> /work/wit/router.wit <<'WIT'
world combined {
 include router;
 export ksip:deferred/policy@0.1.0;
 export ksip:deferred/late-fork@0.1.0;
 export ksip:deferred/live-fork@0.1.0;
}
WIT
cd /work/sdks/go
wit-bindgen-go generate --world combined --out gen /work/wit
mkdir -p cmd/access
cp /source/benchmarks/asbc/access/go/*.go cmd/access/
cp /source/sdks/go/cmd/example/allocator.go cmd/access/
test -z "$(gofmt -l cmd/access)"
go mod verify
go test ./cmd/access
tinygo build -target=wasm-unknown -panic=trap -o /tmp/access-core.wasm ./cmd/access
wasm-tools component embed /work/wit /tmp/access-core.wasm -w combined -o /tmp/access-embedded.wasm
wasm-tools component new /tmp/access-embedded.wasm -o /tmp/access.wasm
wasm-tools validate --features component-model /tmp/access.wasm
wasm-tools component wit /tmp/access.wasm > /tmp/access.wit
imports=$(sed -n 's/^  import //p' /tmp/access.wit)
expected=$(printf '%s\n' 'ksip:routing/types@0.1.0;' 'ksip:routing/host@0.1.0;')
[ "$imports" = "$expected" ] || { echo "unexpected imports: $imports" >&2; exit 1; }
cp /tmp/access.wasm /out/access.wasm
