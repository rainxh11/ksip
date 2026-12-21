#!/bin/sh
set -eu
umask 077
openssl genpkey -algorithm ED25519 -out /keys/signing.key >/dev/null 2>&1
openssl pkey -in /keys/signing.key -pubout -outform DER -out /tmp/pub.der
tail -c 32 /tmp/pub.der > /deploy/signing.pub
test "$(wc -c < /deploy/signing.pub)" -eq 32
install -m 644 /fixtures/server.toml /deploy/server.toml
install -m 644 /input/proxy.wasm /deploy/router.wasm
install -m 644 /input/failure.wasm /deploy/failure.wasm
install -m 644 /input/deny.wasm /deploy/deny.wasm
chmod 644 /deploy/signing.pub
python3 /fixtures/sign.py no-fallback
exec sleep infinity
