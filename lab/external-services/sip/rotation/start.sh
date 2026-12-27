#!/bin/sh
set -eu
cd /tmp
cp /guest/managed.wasm guest.wasm
digest=$(sha256sum guest.wasm | cut -d' ' -f1)
cat >server.toml <<EOF
[server]
listen = "172.29.77.$NODE:5060"
workers = 2
queue_capacity = 16
[routing]
component = "guest.wasm"
[application]
domain = "$TENANT"
[proxy]
advertised = "172.29.77.$NODE:5060"
trusted_ingress = "172.29.77.30:5061"
upstream = "172.29.77.30:5070"
target_domain = "upstream.invalid"
[external]
application = "probe"
tenant = "$TENANT"
components = ["$digest"]
timeout_ms = 450
stores = 8
bytes = 65536
# The conformance guest also imports TCP and DNS for the separate echo probe.
tcp = ["172.29.77.$PROVIDER:9000"]
dns = [{ name = "billing.internal", address = "172.29.77.$PROVIDER" }]
[[external.http]]
host = "billing.internal"
address = "172.29.77.$PROVIDER:8443"
ca_file = "/run/ksip/ca.pem"
paths = ["/allow"]
[[external.service]]
name = "billing"
host = "billing.internal"
address = "172.29.77.$PROVIDER:8443"
secret_file = "/run/ksip/http-token"
ca_file = "/run/ksip/ca.pem"
epoch = $PROVIDER
connections = 2
timeout_ms = 350
[external.service.kind.http]
get = ["/authenticated", "/slow"]
post = []
EOF
exec /binary/ksip --config server.toml
