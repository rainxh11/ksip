# Build from repository root after building the pinned ksip-dev image.
FROM ksip-dev:0.2.2
RUN rustup target add wasm32-unknown-unknown \
    && curl -fsSL https://github.com/bytecodealliance/wasm-tools/releases/download/v1.240.0/wasm-tools-1.240.0-x86_64-linux.tar.gz -o /tmp/wasm-tools.tar.gz \
    && echo 'b6ad301b8ac65e283703d1a5cf79280058a5f5699f8ff1fcaf66dbcf80a9efae  /tmp/wasm-tools.tar.gz' | sha256sum -c - \
    && tar -xzf /tmp/wasm-tools.tar.gz -C /tmp \
    && install /tmp/wasm-tools-1.240.0-x86_64-linux/wasm-tools /usr/local/bin/wasm-tools \
    && rm -rf /tmp/wasm-tools.tar.gz /tmp/wasm-tools-1.240.0-x86_64-linux
