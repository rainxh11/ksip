# Check the five routing starters

From the repository root, use a POSIX shell and Linux/amd64 Docker with
BuildKit. The first builds download toolchains and locked packages. The
generator package build runs Forge v0.2.2 formatting, tests, Clippy, the
release WASI build and offline npm smoke tests. The exported tarball is local.

```sh
set -eu
docker build --target dev -t ksip-dev:0.2.2 .
docker build -f tools/ksip-routing/Dockerfile --output type=local,dest=artifacts/ksip-routing .
mkdir -p .cache
work=$(mktemp -d "$PWD/.cache/starters-XXXXXX")
node=node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944
docker run --rm --network none -e npm_config_offline=true \
  -v "$PWD/artifacts/ksip-routing:/pkg:ro" -v "$work:/projects" -w /projects "$node" \
  sh -ec 'for sdk in csharp rust go typescript dart; do
    npx --yes --package=/pkg/ksip-routing-0.1.0.tgz ksip-routing --sdk "$sdk" "$sdk"
  done'
for sdk in csharp rust go typescript dart; do
  docker build --output "type=local,dest=$work/$sdk/out" "$work/$sdk"
done
docker run --rm -v "$PWD:/workspace:ro" -v ksip-cache:/cache ksip-dev:0.2.2 \
  forge build --locked -p ksip-runtime --bin starter_conformance
docker run --rm --network none -v "$work:/projects:ro" -v ksip-cache:/cache:ro \
  ksip-dev:0.2.2 sh -ec '
    check=/cache/forge-target/debug/starter_conformance
    for sdk in rust go typescript dart; do
      "$check" --strict "/projects/$sdk/out/policy.wasm"
    done
    "$check" --csharp /projects/csharp/out/policy.wasm'
```

The checker verifies successful initialization, schema-zero rejection,
OPTIONS 200, a single allowed INVITE destination, ACK and CANCEL drops,
unknown destination and method rejection, relay restrictions and recovery.
It also checks that strict linking rejects the C# imports, the diagnostic
profile cannot proxy and the starter C# proxy profile rejects non-UDP
requests and edited relays. The strict profile checks destination
authorization and absence of request edits. The tests use synthetic UDP
metadata and the real KSIP Wasmtime host. They send no SIP traffic.

The SDKs expose different feature sets. See the [adapter decision](adr/js-routing.md)
for limits of the two JavaScript-based guests. Node may print its experimental
WASI warning while launching the CLI.
