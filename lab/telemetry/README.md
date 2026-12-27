# Native observation qualification

The two lab networks carry synthetic identities only. Neither Compose file
publishes a host port. The [HOMER lab](../homer/README.md) checks storage
and search. This lab checks the independent trace pipeline, HEP wire format,
faults and live dashboards. See the [operator guide](../../docs/observation.md)
for the security boundary and loss counters.

## Run the stack

Use PowerShell 7.3 or newer, Linux Docker and the repository's prepared
`ksip-dev:0.2.2`, `ksip-rust-sdk:0.1.0`, `ksip-cache` and `ksip-registry`.
The registry volume must contain the [generation guest](../parking/build-generations.sh)
dependencies for offline builds. Prepare the production guest used by
[the transport checks](TRANSPORTS.md). From the repository root run

```powershell
./lab/telemetry/run.ps1
```

The runner builds 18 policy components and the server with Forge, then
uses real process probes. The TLS probe generates its own CA. The outage
probe deliberately leaves a port unavailable. The post-commit probe
uses a local OTLP assertion server. The final stage starts a private,
digest-pinned [stack](compose.yml) with OpenTelemetry Collector, Tempo,
Prometheus and Grafana. The runner checks the real Grafana API, including
its data source proxies, and removes the disposable project. Keep the
generated Grafana password out of logs. Never reuse this lab as a shared
Grafana installation.

| Check | Expected result |
| --- | --- |
| [HEP framing](check.py) | Exact tuples, immutable SIP bytes, segmented TCP, reconfiguration, wrong TLS CA and name, reset, loss, queue limits and shutdown |
| [Transport framing](TRANSPORTS.md) | Four TCP, four mutual TLS, two WS and two WSS messages |
| [Independent outages](failure.py) | Four pinned-generation scenarios per mode. With OTLP down the healthy HEP sink still receives records. Both down preserves routing decisions |
| [Effect outcomes](effects.py) | No targets, lost gateway response, guest trap, safe 503 and subsequent recovery. One recorded push per wait |
| [Live backend](live.py) | Six generation checks, a trace link from a resumed call to a different REGISTER trace, six dashboard series, denied out-of-scope lookup and a firing loss alert |

## Additional process checks

Run `sh lab/telemetry/correlate.sh` after the main build to exercise the
same deferred call through Grafana and a new HOMER 11.0.394 lake. It needs
the [HOMER lab prerequisites](../homer/README.md), including outbound access
for the initial extension installer. No test service has an external route.
The probe forwards each independently checked HEP frame once to the private
UDP listener, preserving its original timestamp and endpoints. This validates
stored groups from the same live run. It cannot measure native ingest delay.
The script destroys the synthetic lake and monitoring project on exit.

The first run failed the registration assertion. HOMER's JSON uses
`session_id` on registration rows and `cid` on call rows. With this distinction
the repeat exited 0. The two REGISTER groups returned six records each.
The resumed, cancelled, denied and new calls returned 14, 7, 4 and 7, for
44 matching records from capture ID 1001. Every stored payload had its
Call-ID, zero body length and no digest challenge or credential headers.

Run individually after the main build. The long case runs through the
actual native timers. Keep the generation directory read-only during the run.

```powershell
docker run --rm --network none -v "${PWD}:/workspace:ro" -v ksip-cache:/cache:ro -v "${PWD}/.cache/homer/generations:/generations:ro" ksip-dev:0.2.2 python3 -Bu lab/telemetry/effects.py --churn
```

- [Live and late fork observations](FORKS.md)
- [Serial 503 failover](../observe-failover/README.md)
- [RTPengine SDP rewrites](../observe-media/README.md)
- [Cluster ownership and isolated deployments](../observe-cluster/README.md)
- [SIPp capture load](../observe-load/README.md)

A local receiver proves what left KSIP. Only authenticated search or
independent retrieval from a real backend demonstrates stored results.

## Repeated collector loss

```powershell
docker run --rm --network none -v "${PWD}:/workspace:ro" -v ksip-cache:/cache:ro ksip-dev:0.2.2 sh -ec 'cp /cache/forge-target/debug/ksip /tmp/ksip; timeout 700 python3 -Bu lab/telemetry/soak.py /tmp/ksip'
```

On 2026-12-27 the 600-second run exited 0. Sixty cycles restarted the
receiver, switched to a refused address and disabled capture. All 3,000
OPTIONS received the same response, with 3,000 frames decoded and 3,000
accounted unavailable. All 180 reloads completed. At each cycle boundary
the server returned to two threads, five open descriptors and zero reserved
slots. Resident pages started at 3,672, peaked at 4,255 and ended at 4,014.
The test covers exporter lifecycle at low rates. The separate deferred
churn and SIPp suites exercise native generation retirement and call load.
