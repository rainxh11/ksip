ARG RUST_IMAGE=rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
FROM ${RUST_IMAGE} AS build
ENV FORGE_HOME=/opt/forge PATH="/opt/forge/bin:${PATH}" RUSTC_WRAPPER="" CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/target FORGE_STORE=/tmp/forge-store
COPY install-forge.sh /tmp/install-forge.sh
RUN sh /tmp/install-forge.sh && rustup target add wasm32-unknown-unknown
RUN curl -fsSL https://github.com/bytecodealliance/wasm-tools/releases/download/v1.240.0/wasm-tools-1.240.0-x86_64-linux.tar.gz -o /tmp/tool.tgz \
 && echo 'b6ad301b8ac65e283703d1a5cf79280058a5f5699f8ff1fcaf66dbcf80a9efae  /tmp/tool.tgz' | sha256sum -c - \
 && tar xzf /tmp/tool.tgz -C /tmp && install /tmp/wasm-tools-1.240.0-x86_64-linux/wasm-tools /usr/local/bin/wasm-tools
WORKDIR /work
COPY . .
RUN forge test --locked && forge build --locked --release --target wasm32-unknown-unknown \
 && wasm-tools component new /tmp/target/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o /policy.wasm \
 && wasm-tools validate --features component-model /policy.wasm
FROM scratch
COPY --from=build /policy.wasm /policy.wasm
