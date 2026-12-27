# 05 — Data-only TOML, reload, performance and capacity

## 1. Proposed KSIP configuration

Add to existing TOML schema; no routing rules or loadmodule directives. Names below are specification proposals, not implemented options. Keep optional observability configurable with sensible defaults, default HEP disabled. Explicit endpoints: examples choose UDP 9060 and TCP 9061; actual HOMER receiver must be configured to match (some upstream recipes use TCP 9060; TLS example may also use 9061, so choose nonconflicting port). Validate selected version rather than treating these as global defaults.

```toml
[observability]
enabled = true
node_id = "ksip-edge-01"

[observability.capture]
enabled = false
ingress = true
egress = true
capture_sdp = false
capture_retransmissions = true
sample_rate = 1.0
max_payload_bytes = 32768
exclude_methods = []
# Constrain to authorized deployment scope and trust boundaries.
privacy_profile = "sanitized"

[observability.capture.redaction]
enabled = true
headers = ["Authorization", "Proxy-Authorization",
           "Authentication-Info", "Proxy-Authentication-Info",
           "X-Auth-Token"]
uri_parameters = ["pn-prid", "pn-param"]
body_policy = "strip"
on_error = "drop_capture"

[observability.hep]
enabled = false
version = 3
destination = "homer:9061"
transport = "tcp"
capture_id = 1001
# auth_key_env = "KSIP_HEP_AUTH_KEY"
queue_capacity = 65536
queue_max_bytes = 67108864
batch_size = 128
batch_max_bytes = 1048576
max_frame_bytes = 65535
udp_max_datagram_bytes = 1200
max_queue_age_ms = 5000
flush_interval_ms = 10
connect_timeout_ms = 1000
write_timeout_ms = 1000
reconnect_min_ms = 250
reconnect_max_ms = 10000
shutdown_flush_timeout_ms = 1000
overflow_policy = "drop_newest"

# TLS mode, use explicitly configured receiver endpoint (example 9062).
# [observability.hep.tls]
# server_name = "homer.example.internal"
# ca_file = "/etc/ksip/ca.pem"
# client_certificate = "/etc/ksip/cert.pem"
# client_key = "/etc/ksip/key.pem"

[observability.opentelemetry]
enabled = true
protocol = "grpc"
endpoint = "http://otel-collector:4317"
service_name = "ksip"
trace_sample_rate = 0.1
export_timeout_ms = 1000
queue_capacity = 8192

[observability.prometheus]
enabled = true
bind = "127.0.0.1:9090"

[observability.homer_ui]
enabled = false
base_url = "https://homer.example.internal"
# api_token_env = "KSIP_HOMER_READ_TOKEN"
```

Lab profile explicitly enables capture and HEP, changes Prometheus bind to isolated network if required, uses synthetic payloads. Production enablement requires trusted endpoints and privacy review. Validate booleans/enum values, endpoint host/port and allowed egress, u32 capture ID, unique per deployment, sample range finite 0..1, queue and payload sized within process limit, batch <= queue, frame <= u16 max, UDP cap <= validated frame and safe MTU policy, duration nonzero and retry bounds, cert paths/trust, no plaintext on untrusted network. Redaction false or unrestricted payload mode must be disallowed by production policy or gated by explicit privileged lab config. Ensure body_policy and capture_sdp do not contradict. Validate secrets references without printing resolved values. Reject unknown keys per existing schema. If capture disabled, no exporter required; OTel/metrics independent. YAML equivalent if already supported.

## 2. Reload integration

Native exporter lifetime isn't pinned to guest generation. Keep current config policy generation for each observation and export destination epoch; routing generation is separate. Validate candidate alongside existing atomic snapshot; structural invalid settings reject candidate; unreachable collector is degraded observability, not invalid SIP config. Stage new endpoint worker/config, swap policy atomically; stop old admission and safely release resources. No cross-trust queue migration. On same compatible endpoint, decide whether old sanitized queue drains within bound or drops; account counts. Privacy loosening requires authorization; tightening applied immediately and purges incompatible queued data. Old in-flight transaction still resumes its original routing/config semantics but cannot bypass current capture privacy policy. Metrics preserve generation lifecycle without unbounded labels.

## 3. Capacity estimation

Estimated raw SIP payload bytes/s = calls per second × observed messages per call × average bytes/message × sampling rate + noncall signaling. Count both RX and TX, forks/retries and each capture agent separately. Add HEP metadata, network/TLS overhead, index/catalog, compression and backup/replication cost. At 100 CPS, 20 observations/call, 1200 B per observed message and 100% sampling: 2,400,000 B/s payload (19.2 Mbit/s); 207.36 GB/day raw decimal; 69.12 GB/day assuming 3:1 compression; 483.84 GB for 7 days excluding overhead. This is not measured compression or total disk size. OPTIONS/REGISTER and multiple Asterisk/KSIP capture points can increase volume.

Queue sizing: Q bytes >= expected event bytes/s × tolerated transient queue time, capped to resource budget; do not keep minutes of stale backlog by default. 64 MiB at 2.4 MB/s represents about 28 s payload only, but 5 s max age makes effective retention lower; overhead reduces capacity. Queue event limit 65,536 is secondary. Budget includes event metadata, buffer allocator overhead, in-flight and batch bytes; verify process RSS under adversarial large payload. Use short age for observability usefulness and avoid burst replay after long outage.

## 4. Performance test plan

Measure capture disabled, enabled no sink pressure, 10% sample, full capture, redacted SDP optional, collector down, slow sink, reload, TLS and multi-node captures. Run fixed workload on same hardware/release/config; load ramp (e.g. 10/50/100 CPS then increasing until baseline limit), warm up, steady state ≥60s and repeated runs; include OPTIONS/registration burst and concurrent deferred calls. Capture CPS/throughput, INVITE-to-response p50/p95/p99, timer lateness, CPU/RSS, parse time, sanitize time, enqueue time, drops by reason, exporter bandwidth and sink ingestion lag. Report actual test profile, confidence/variance, collector storage footprint and observed compression. Distinguish payload capture rate from collector persisted/searchable rate. Use mock sink for exact frame counts; upstream indexing may be asynchronous and may deduplicate.

Initial proposed engineering gates (user may tune after baseline): no call failures or extra transactions attributable to collector outage; no unbounded memory/queue growth; no SIP worker I/O waiting; capture disabled p95 within 5% of baseline (or justify noise); at agreed nominal capacity enabled p95 ≤10% regression and throughput ≥90% baseline, no unexplained loss at healthy provisioned sink. These are targets, not measured outcomes. During overload intentional capture drops acceptable and visible. Never drop actual SIP because HEP quota consumed. Profile hot path and compare before optimizing; avoid costly copies when disabled.
