#!/bin/sh
set -eu
umask 077
openssl genpkey -algorithm ED25519 -out /keys/signing.key >/dev/null 2>&1
openssl pkey -in /keys/signing.key -pubout -outform DER -out /tmp/pub.der
tail -c 32 /tmp/pub.der > /deploy/signing.pub
test "$(wc -c < /deploy/signing.pub)" -eq 32
install -m 644 /lab/server.toml /deploy/server.toml
if [ "${KSIP_MEDIA_RELOAD_RECOVERY:-0}" = 1 ]; then
  printf '\n[media_recovery]\ndirectory = "/var/lib/ksip/media"\n' >> /deploy/server.toml
fi
install -m 644 /input/proxy.wasm /deploy/router.wasm
install -m 644 /input/proxy.wasm /deploy/proxy.wasm
install -m 644 /input/phase5-deny.wasm /deploy/deny.wasm
printf '%s\n' 'invalid synthetic WASM candidate' > /deploy/invalid.wasm
chmod 644 /deploy/signing.pub /deploy/invalid.wasm
python3 /lab/sign.py v2
exec sleep infinity
