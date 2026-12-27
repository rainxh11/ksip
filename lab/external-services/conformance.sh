#!/bin/sh
set -eu
target=${CARGO_TARGET_DIR:?}
cd lab/external-services
name=${1:-guest}
sha=$(sha256sum "$target/$name.wasm" | cut -d' ' -f1)
profile=external.toml
if [ "$name" = managed ]; then profile=managed.toml; fi
sed -e "s/@SHA256@/$sha/g" -e "s/guest.wasm/$name.wasm/" proxy.toml "$profile" > "$target/probe.toml"
if [ "$name" = database ]; then
  sed -i '/^\[external\]$/a fuel = 500000000\nguest_secrets = { DB_PASSWORD = "/run/ksip/postgres-guest", CACHE_PASSWORD = "/run/ksip/redis-guest" }' "$target/probe.toml"
fi
if [ "${KSIP_TLS:-0}" = 1 ]; then
  test "$name" = managed
  sed -i '/^\[\[external.service\]\]/,$ {
      s/172.29.77.10:8080/172.29.77.10:8443/
      s/172.29.77.12:6379/172.29.77.12:6380/
      /^secret_file = .*http-token/a ca_file = "/run/ksip/ca.pem"
      /^secret_file = .*\(postgres\|redis\)-service/a ca_file = "/run/ksip/db-ca.pem"
  }' "$target/probe.toml"
  cat tls.toml >> "$target/probe.toml"
fi
cd ../..
forge run --offline --locked -p ksip-runtime --bin external_conformance -- "$target/probe.toml"
if [ "$name" = managed ] && [ "${KSIP_TLS:-0}" = 0 ]; then
  KSIP_EXTERNAL_CONFIG="$target/probe.toml" forge test --offline --locked -p ksip --test external_generations -- --ignored
fi
