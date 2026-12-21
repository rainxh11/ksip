FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS tools
RUN curl -fsSL https://github.com/bytecodealliance/wasm-tools/releases/download/v1.240.0/wasm-tools-1.240.0-x86_64-linux.tar.gz -o /tmp/tool.tar.gz \
 && echo 'b6ad301b8ac65e283703d1a5cf79280058a5f5699f8ff1fcaf66dbcf80a9efae  /tmp/tool.tar.gz' | sha256sum -c - \
 && tar -xzf /tmp/tool.tar.gz -C /tmp \
 && install /tmp/wasm-tools-1.240.0-x86_64-linux/wasm-tools /tmp/wasm-tools

FROM tinygo/tinygo:0.39.0@sha256:0e51d243c1b84ec650f2dcd1cce3a09bb09730e1134771aeace2240ade4b32f5
USER root
ENV GOPATH=/go PATH=/go/bin:/usr/local/tinygo/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY --from=tools /tmp/wasm-tools /usr/local/bin/wasm-tools
RUN go install go.bytecodealliance.org/cmd/wit-bindgen-go@v0.7.0
WORKDIR /work/sdks/go
ENTRYPOINT ["sh", "/work/sdks/go/build.sh"]
