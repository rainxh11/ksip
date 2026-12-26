# Build with the repository root as context.
FROM ksip-dev:0.2.2 AS generator
RUN rustup target add wasm32-wasip1
WORKDIR /repo
COPY scripts/install_forge_linux.sh scripts/
COPY wit/router.wit wit/
COPY sdks/csharp/Sdk/*.cs sdks/csharp/Sdk/*.csproj sdks/csharp/Sdk/packages.lock.json sdks/csharp/Sdk/
COPY sdks/csharp/trial/packages.lock.json sdks/csharp/trial/nuget.config sdks/csharp/trial/
COPY sdks/rust/Cargo.lock sdks/rust/starter.rs sdks/rust/
COPY sdks/go/go.mod sdks/go/go.sum sdks/go/
COPY sdks/go/sip/sip.go sdks/go/sip/
COPY sdks/go/cmd/example/allocator.go sdks/go/cmd/example/
COPY sdks/js-component sdks/js-component
COPY sdks/typescript sdks/typescript
COPY sdks/dart sdks/dart
WORKDIR /repo/tools/ksip-routing
COPY tools/ksip-routing/Cargo.toml tools/ksip-routing/Cargo.lock tools/ksip-routing/stage.sh tools/ksip-routing/build.rs ./
COPY tools/ksip-routing/src src/
COPY tools/ksip-routing/templates templates/
RUN --network=none sh stage.sh /repo && forge fmt -- --check && forge test --locked \
    && forge clippy --locked --all-targets -- -D warnings \
    && forge build --locked --release --target wasm32-wasip1 \
    && cp /cache/forge-target/wasm32-wasip1/release/ksip-routing.wasm /cli.wasm
FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944 AS package
WORKDIR /package
COPY tools/ksip-routing/package.json tools/ksip-routing/README.md ./
COPY --chmod=755 tools/ksip-routing/bin/ksip-routing.cjs bin/
COPY --from=generator /cli.wasm bin/ksip-routing.wasm
COPY tools/ksip-routing/test-npx.sh /test-npx.sh
RUN --network=none mkdir /out && npm pack --offline --pack-destination /out && sh /test-npx.sh
FROM scratch AS output
COPY --from=package /out/ /
