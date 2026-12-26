#!/bin/sh
set -eu
fetch() {
    curl -fsSL --retry 3 "$1" -o /tmp/archive
    echo "$2  /tmp/archive" | sha256sum -c -
    mkdir -p "$3"
    tar xf /tmp/archive -C "$3" --strip-components=1
    rm /tmp/archive
}
fetch https://bellard.org/quickjs/quickjs-2025-09-13-2.tar.xz 996c6b5018fc955ad4d06426d0e9cb713685a00c825aa5c0418bd53f7df8b0b4 quickjs
make -C quickjs -j3 qjsc
fetch https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-29/wasi-sdk-29.0-x86_64-linux.tar.gz 87d1d1a2879d139cdc624b968efad3d4a97b8078cdff95e63ac88ecafd1a0171 /opt/wasi
fetch https://github.com/bytecodealliance/wit-bindgen/releases/download/v0.46.0/wit-bindgen-0.46.0-x86_64-linux.tar.gz 8f426d9b0ed0150c71feea697effe4b90b1426a49e22e48bc1d4f4c6396bf771 .
fetch https://github.com/bytecodealliance/wizer/releases/download/v8.0.0/wizer-v8.0.0-x86_64-linux.tar.xz cceb06501e56123ad1fe1228a093cf672029a3c818aa8d920d7c889f178a2732 .
fetch https://github.com/bytecodealliance/wasm-tools/releases/download/v1.240.0/wasm-tools-1.240.0-x86_64-linux.tar.gz b6ad301b8ac65e283703d1a5cf79280058a5f5699f8ff1fcaf66dbcf80a9efae .
