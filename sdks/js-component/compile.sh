#!/bin/sh
set -eu
./wit-bindgen c --world router router.wit
# dtoa includes setjmp.h but uses no non-local jumps. Exclude that unused
# header rather than enabling Wasm exceptions for WASI SDK 29.
sed '/#include <setjmp.h>/d' quickjs/dtoa.c > dtoa.c
/opt/wasi/bin/clang -O2 -Iquickjs -DEMSCRIPTEN -D_GNU_SOURCE -DCONFIG_VERSION='"2025-09-13"' \
    -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS -fno-strict-aliasing \
    -c quickjs/quickjs.c quickjs/libregexp.c quickjs/libunicode.c quickjs/cutils.c dtoa.c \
    router.c adapter.c isolation.c
