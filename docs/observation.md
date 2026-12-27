# Operating native SIP observation

## Establish the trust boundary

Start with one isolated deployment per operator trust domain. Keep HEP,
OTLP, scrape endpoints, DNS, collector storage and query credentials separate
between domains. KSIP treats the operator as authorized for **all** calls
in its deployment. A tenant name, a SIP header, a trace ID or a dashboard
filter cannot authorize a user. Deny access from subscriber networks.

The default server starts with capture off. With observation enabled, bind
the SIP listener to a specific local address. An unspecified address cannot
identify the actual destination of an incoming UDP datagram. Ambiguous
tuples increment `invalid`. No guest receives exporter access. Transaction
routing, CDRs and accounting continue independently.

The allowlist retains the **actual Call-ID**, capture ID, endpoints, timestamp,
method, status and CSeq. It pseudonymizes tags and the top Via branch. It
replaces URIs, Via hosts, display names and reason phrases and omits all
bodies, credentials and unselected headers. The new Content-Length is zero.
The copy cannot reproduce the original message. Call-IDs and IPs remain
sensitive. Exclude any deployment whose Call-IDs contain credentials. This
policy applies to KSIP only. Asterisk's native exporter can send unredacted
headers and SDP. Keep that exporter confined to synthetic traffic unless
a separate, tested privacy control protects it.

## Configure a canary

Mount a dedicated operator-owned configuration file read-only inside the
server container. Set `KSIP_OBSERVABILITY` to its absolute path before launch.
To allow later changes, mount the containing directory and replace the file
atomically there. Set access controls on the host directory and the Docker
control socket. Start with one instance and unique node and capture IDs.

```toml
metrics = "127.0.0.1:9400"

[hep]
destination = "127.0.0.1:9060"
transport = "tcp"
capture_id = 1001
sample_basis_points = 100
ingress = true
egress = true
exclude_methods = ["MESSAGE"]
queue_capacity = 4096
queue_max_bytes = 8388608
max_queue_age_ms = 5000
timeout_ms = 250

[otel]
destination = "127.0.0.1:4318"
node_id = "edge-01"
capacity = 4096
```

Loopback means the server's network namespace. These sample endpoints
require co-located receivers. The [private lab](../lab/telemetry/compose.yml)
uses separate containers and fixed private addresses. The [HEP fixture](../lab/homer/observe.toml)
and [live probe](../lab/telemetry/live.py) exercise the actual configuration.
Unknown keys, public addresses, port zero, invalid capacities and inconsistent
TLS settings fail validation. An invalid initial file prevents startup.
An unreachable collector leaves SIP running.

| Setting | Contract |
| --- | --- |
| HEP transport | `tcp`, `udp` or `tls`. One HEP3 frame per UDP datagram. Default UDP ceiling 1,200 bytes. All encoded copies have a hard 1,792-byte ceiling |
| Selection | 0–10,000 basis points. A keyed Call-ID bucket keeps the same call together. 100 means 1%. Filters apply to matching CSeq methods in both directions. Traces are independent |
| Budget | 1–65,536 slots, 2,048–67,108,864 bytes. Effective slots are the smaller of the slot limit and byte budget divided by 2,048, rounded down. Reserved during processing through completion |
| Timing | Queue age 1–30,000 ms. Connect/write timeout 10–1,000 ms. Reconnect backoff has jitter. No frame retry after a write attempt |
| Trace export | OTLP/HTTP JSON to a private collector, batch up to 32, capacity 1–16,384, age 3 s, request budget 200 ms. Use the pinned collector's closing connection and JSON response. Unreadable, oversized or chunked responses count as loss |
| Memory | Reservations bound the capture queue. Budget additional memory for parsing, threads, TLS, bounded trace batches, indexes, allocator and kernel socket buffers |

For a TLS receiver replace `transport` with `"tls"` and add the following
inside `[hep]`. Set the destination port to the receiver's actual TLS port.

```toml
ca_file = "/run/ksip/collector-ca.pem"
server_name = "capture.internal"
```

The private test receiver verified server identity and rejected both wrong
name and wrong trust anchor. The pinned HOMER lab uses TCP on its internal
bridge. HEP client certificates and authenticated HEP chunks are outside
the deployed profile. Use network policy to allow only the authorized
collector and exporters. Use an authenticated tunnel or local sidecar for
traffic crossing a trust boundary, including OTLP and metrics. Restrict
scrapes to the monitoring host. The exporter does no hostname resolution.

## Reload and disable

1. Keep the old file and its trust material available for rollback. Record
   the change owner, timestamp, capture ID, sampling rate and destination.
2. Replace the file, then send `docker kill --signal=USR2 <container>` to
   the running KSIP process. Verify the policy publication log and an
   increment of `ksip_hep_reloads`. A rejection increments `rejected` and
   leaves the previous policy active.
3. To stop capture remove the entire `[hep]` table. To stop tracing also
   remove `[otel]`. Keep existing top-level settings. The old worker drops
   queued frames on replacement. Data already handed to a socket or remote
   store may survive. Wait for zero retained records. Keep metrics available
   during this check. Apply the same procedure to restore the prior file.
4. Change scrape address, operator directory or correlation key only during
   a controlled restart. Drain SIP on the node before stopping it. The
   exporter has a bounded shutdown wait. An abrupt stop can lose buffered
   observations. Never replay SIP or push effects to reconstruct telemetry.

Routing reload uses SIGHUP separately. Waiting calls retain their original
routing generation. Capture follows the current policy even for older calls.

## Correlate without exposing credentials

For related nodes only, install the same **32 random binary bytes** in an
absolute regular file owned by the service UID with mode 0600. Add
`correlation_key_file = "/run/ksip/correlation.key"` above the tables. Use
a separate key per trust domain. The default key is random on each process
start. Rotate in a coordinated drain and restart. Rotation changes sampling,
pseudonyms and trace identifiers. Synchronize node clocks and monitor drift.
Treat wall-clock order across nodes as approximate. Owner epoch and flow
metadata describe the native delivery attempt. A submit cannot prove the
remote socket wrote bytes or that an in-flight transaction can migrate.

For optional local lookup, set `operator_dir = "/run/ksip/operator"` above
the tables and provision that directory as mode 0700 owned by KSIP. The
UNIX socket has mode 0600. With tracing active the local index can resolve
up to eight trace IDs for a Call-ID and node over at most five minutes.
The index holds at most 8,192 observations. A miss can indicate eviction,
sampling gaps, invalid scope, a restart or collector trouble. Link generation
does not establish ingestion. Use the [operator client](../scripts/observation_links.py)
under the authorized service account. Supply the Call-ID on stdin.

```sh
python3 scripts/observation_links.py --directory /run/ksip/operator \
  --node edge-01 --seconds 120 --homer https://homer.internal \
  --grafana https://grafana.internal
```

Keep the resulting links private. They contain the URL-encoded Call-ID or
trace ID and time bounds. Require authenticated access to each service and
restrict browser history, access logs and referrers. The client accepts
HTTPS origins only. The server logs grants and denials without query text.

## Diagnose loss

Scrape `GET /metrics` privately. Use counter differences across a window
within one process lifetime. Wait for a quiet queue before reconciling
non-atomic scrapes. For the `ksip_hep_` prefix, verify

```text
attempted = filtered + invalid + oversize + quota + busy + admitted
admitted  = sent + unavailable + uncertain + expired + revoked + retained
```

| Signal | Action |
| --- | --- |
| `quota`, `busy`, `bytes`, `capacity_bytes` | Check traffic bursts and collector speed. Reduce sampling before increasing memory. Inspect CPU and RSS separately |
| `invalid`, `oversize` | Check exact bind addresses, SIP framing, method, Call-ID and UDP ceiling. Keep redaction enabled |
| `unavailable`, `connect_errors`, `connections` | Check port, firewall, CA, name and collector lifecycle. Backoff drops new work without an unbounded retry queue |
| `uncertain` | A partial write may have reached the receiver. The stream closes. Do not resend |
| `expired`, `revoked` | Queue deadline elapsed or old policy retired. Correlate with change records |
| `sent`, `wire_bytes` | Local write and encoded byte counts only. Confirm ingestion by querying a known synthetic call within a bounded window |
| `hook_ns`, `queue_delay_ns`, `export_ns` | Cumulative HEP producer work, admission-to-dequeue elapsed time and worker processing. Divide deltas by attempts or dequeues as appropriate. These averages do not describe the tail |
| `send_errors`, `worker_errors` | Investigate real SIP write failures and exporter worker faults separately |
| `ksip_otel_queued`, `ksip_otel_accepted`, `ksip_otel_dropped` | Check collector response, rejected spans, Tempo search and end-to-end delay. Keep tracing health separate from call readiness |

The [rules](../lab/telemetry/alerts.yml) cover observation loss, pressure and
missing scrapes. Monitor collector disk, catalog health, ingestion delay,
clock skew and SIP response latency independently. The [dashboard](../lab/telemetry/dashboard.json)
shows local writes, reservations, losses and trace outcomes.

## Bound storage and rehearse upgrades

Keep the lake on storage separate from SIP state. The disposable lab removes
the whole project after a run. Its upstream retention defaults are unsuitable
as a production policy. Set site-specific retention by table, enforce volume
and backup quotas, encrypt storage and test restore. One example canary
budget is 2 GiB for a one-day synthetic lake and one offline copy capped at
2 GiB. Alert at 70% and disable export at 85% pending investigation. Adjust
to measured event rate, bytes per frame, index overhead and replication.
These figures are suggested operator limits. KSIP cannot enforce them on
remote systems. The disposable Prometheus store has 2 h / 128 MB limits and
Tempo has 2 h block retention.

Before upgrading, disable export, drain writes, stop the collector and clone
a consistent lake within the backup quota. Verify the previous digest against
the clone, start the candidate on a separate copy and repeat authentication,
known-call search, fresh ingestion and age-based deletion. Restore the old
image **and** its untouched snapshot if any check fails. Remove expired
copies and verify their lifecycle independently. A zero-row result alone
does not prove physical erasure. See the [qualification record](../lab/homer/README.md).

The supported trace route is Collector → Tempo → Grafana. Direct HOMER OTLP
is optional and remains off because no equivalent mapping of native span
links and generation fields was qualified. RTCP is also excluded. The presence
of an Asterisk module alone does not prove report mapping or association.
KSIP never captures RTP packets.
