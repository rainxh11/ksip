#!/bin/sh
set -eu
cd /tmp
cp /target/managed.wasm /target/candidate.wasm /deploy/operator.pub .
primary=$(sha256sum managed.wasm | cut -d' ' -f1)
candidate=$(sha256sum candidate.wasm | cut -d' ' -f1)
sed -e 's/guest.wasm/managed.wasm/' -e "s/@SHA256@/$primary\", \"$candidate/" \
    -e 's/^connections = 2$/connections = 4/' /proxy.toml /external.toml > server.toml
cat >> server.toml <<'EOF'

[reload]
public_key = "operator.pub"
manifest = "candidate.toml"
fallback_on_trap = true
EOF
exec /target/debug/ksip --config /tmp/server.toml
