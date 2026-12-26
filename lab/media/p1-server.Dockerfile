FROM alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
RUN addgroup -S -g 10001 ksip && adduser -S -D -H -u 10001 -G ksip ksip
COPY ksip /usr/local/bin/ksip
COPY router.wasm /lab/router.wasm
COPY server.toml /lab/server.toml
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/ksip"]