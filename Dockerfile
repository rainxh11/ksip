# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS dev
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
ENV FORGE_HOME=/opt/forge PATH="/opt/forge/bin:${PATH}" RUSTC_WRAPPER="" \
    CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/forge-target FORGE_STORE=/cache/forge-store
COPY scripts/install_forge_linux.sh /tmp/install_forge_linux.sh
RUN sh /tmp/install_forge_linux.sh && rm /tmp/install_forge_linux.sh \
    && rustup target add x86_64-unknown-linux-musl wasm32-wasip2 \
    && rustup component add rustfmt clippy
WORKDIR /workspace

FROM dev AS build
ARG KSIP_FEATURES=
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY wit ./wit
COPY config ./config
RUN --mount=type=cache,target=/cache/cargo,sharing=locked \
    --mount=type=cache,target=/cache/forge-target,sharing=locked \
    --mount=type=cache,target=/cache/forge-store,sharing=locked \
    case "$KSIP_FEATURES" in \
      "") set -- ;; \
      browser-edge) set -- --features browser-edge ;; \
      dns-pin) set -- --features dns-pin ;; \
      *) echo "Unsupported KSIP build profile" >&2; exit 1 ;; \
    esac \
    && find crates wit -type f -exec touch {} + \
    && forge build --locked --release --target x86_64-unknown-linux-musl -p ksip --bin ksip "$@" \
    && install -D /cache/forge-target/x86_64-unknown-linux-musl/release/ksip /build/ksip

FROM alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a AS runtime
RUN addgroup -S -g 10001 ksip && adduser -S -D -H -u 10001 -G ksip ksip
COPY --from=build /build/ksip /usr/local/bin/ksip
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/ksip"]
