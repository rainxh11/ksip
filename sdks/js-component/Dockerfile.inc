# The language compiler stage above supplies /out/policy.js.
FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS component
WORKDIR /build
COPY component/tools.sh .
RUN sh tools.sh
COPY component/adapter.c component/isolation.c component/compile.sh wit/router.wit ./
RUN sh compile.sh
COPY --from=language /out/policy.js .
RUN --network=none ./quickjs/qjsc -c -N ksip_js -o policy.c policy.js \
    && /opt/wasi/bin/clang -O2 -mexec-model=reactor -Wl,-z,stack-size=524288 -Wl,--strip-all \
        -Wl,--wrap=__wasi_clock_time_get -Wl,--wrap=__wasi_fd_close \
        -Wl,--wrap=__wasi_fd_seek -Wl,--wrap=__wasi_fd_write \
        policy.c *.o -lwasi-emulated-signal -lwasi-emulated-process-clocks -o core.wasm \
    && timeout 30 ./wizer core.wasm -o initialized.wasm \
    && ./wasm-tools component new initialized.wasm -o policy.wasm \
    && ./wasm-tools validate --features component-model policy.wasm \
    && ./wasm-tools component wit policy.wasm > exported.wit \
    && grep '  import ' exported.wit > imports \
    && printf '  import ksip:routing/types@0.1.0;\n  import ksip:routing/host@0.1.0;\n' | cmp - imports
FROM scratch AS output
COPY --from=component /build/policy.wasm /policy.wasm
COPY --from=component /build/quickjs/LICENSE /QuickJS-LICENSE.txt
