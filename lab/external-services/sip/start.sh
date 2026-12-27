#!/bin/sh
set -eu
cd /tmp
if [ "${CONTROL:-}" = 1 ]; then
    cp /control.wasm guest.wasm
    sed -e 's/"lab.invalid"/"sip.lab.invalid"/' -e 's/"upstream.invalid"/"asterisk-a.invalid"/' /proxy.toml > server.toml
    exec /binary/ksip --config /tmp/server.toml
fi
if [ "${MANAGED:-}" = 1 ]; then
    cp /target/managed.wasm guest.wasm
else
    cp /target/guest.wasm guest.wasm
fi
digest=$(sha256sum guest.wasm | cut -d' ' -f1)
sed "s/@SHA256@/$digest/g" /proxy.toml /external.toml > server.toml
exec /target/debug/ksip --config /tmp/server.toml
