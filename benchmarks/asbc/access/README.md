# Registered WebSocket access

[Build](#build) · [Run](#run) · [What is measured](#what-is-measured) · [Wire coverage](#wire-coverage) · [Results](#results) · [Listener comparison](#listener-comparison)

This profile measures calls from a trusted UDP peer to one authenticated
WebSocket client. It uses the same SIPp scenario and client implementation
for Kamailio 6.0.1 and KSIP with Rust, Go and C# components. For multi-minute
UDP load and the 10,000 calls/s overload test see the
[capacity sweep](../capacity/README.md).

For calls after a password change, account suspension and recovery, use the
[PostgreSQL and Digest trial](directory/README.md).
To keep a second tenant online through cancellation, wake and notifier
failover, run the [integrated profile](directory/README.md#two-tenants-and-offline-wake).

## Build

Use PowerShell 7 and Linux amd64 Docker. From the repository root, build
the [base images](../README.md) once. The Rust SDK image uses the shared
offline registry. The first C# adapter build requires network access.
The Kamailio build checks the hashes of four Debian packages.

```powershell
./benchmarks/asbc/build.ps1
docker build -t ksip-homer-sipp:3.7.3 -f lab/prack-sipp/Dockerfile .
./benchmarks/asbc/access/build.ps1
```

Use `-OnlyHost` after changing only KSIP. The access build reads the current
checkout. The three SDK builds create combined routing, continuation and fork
exports in temporary directories. They leave the public SDK interfaces intact.

## Run

```powershell
$run = './benchmarks/asbc/access/run.ps1'
foreach ($target in 'kamailio','rust','go','csharp') {
    & $run -Target $target -FunctionalOnly
}
& $run -Target rust -LoadOnly -Calls 30 -Rate 10 -RunId example
./benchmarks/asbc/access/sweep.ps1 -Calls 100 -Rates 5,10,20 -Trials 2 -RunId exampleSweep
```

The individual runner defaults to both functional checks and a 30-call load
trial. Use a fresh run ID for each experiment. The sweep reverses target
order on alternate trials and writes JSON and a TSV under ignored
`benchmarks/asbc/results/access-runs/`. A failed SIPp trial stays in the
report and makes the sweep exit with an error. A broken fixture stops the run.

## What is measured

1. A fresh container starts the router and a synthetic HTTP introspection
   server on loopback. It has no external network, a read-only root and a
   1 GiB memory limit. The browser peer performs a SIP WebSocket handshake.
2. Both routers require a valid token and a successful upstream REGISTER.
   The trusted registrar returns 200 directly. The confirmed binding lasts
   60 seconds. Keep the scheduled load window within 45 seconds.
3. SIPp 3.7.3 binds the registrar's released UDP port. The [scenario](inbound.xml)
   sends a bodyless INVITE, saves the route set, ACKs the final 200, waits
   200 ms, sends BYE and requires another 200. The WS peer checks the
   order and uniqueness of every received request per Call-ID.
4. A clean run requires the full scheduled call count, zero failures,
   one setup sample per call and exactly one INVITE, ACK and BYE per call
   at the WS endpoint. The reported requests/s counts those received
   requests divided by wall time including SIPp startup, hold and drain.
   Setup p95 measures INVITE to 200. Values below the SIPp clock resolution
   can appear as zero.
5. Every 100 ms the driver sums proportional set size (PSS) across the
   router and its descendants. This apportions shared pages across workers.
   It excludes SIPp and Python. The largest sample can miss brief spikes.
   Do not compare these values directly with the UDP suite's cgroup samples.

## Wire coverage

| Behavior | Kamailio | KSIP with each primary SDK |
| --- | --- | --- |
| Introspection, flow ownership, registration and inbound calls | [Reference fixture](kamailio/README.md) | [Access checks](../../../scripts/access_server_wire.py) |
| Initial feature SUBSCRIBE, NOTIFY and restricted dialog control | [Limited reference](kamailio/FEATURE_SCOPE.md) | [Feature relay](../../../docs/adr/ws-feature-events.md) |
| SHA-256 Digest retry and recovery | [Directory trial](directory/README.md) | Same trial with a short-lived snapshot |
| Two tenants sharing a PBX | [Overlapping registrations](tenants/README.md) | Same call and rejection checks for distinct usernames |
| Directory, subscriptions, outbound SDP and inbound Via privacy | [Combined signaling trial](directory/README.md#combined-signaling-trial) | Same scenario and assertions |
| Inspect a registration, then trigger a local operator event | [Synthetic management command](kamailio/README.md#synthetic-management-command) | [Read-only lookup and check-sync](../../../docs/adr/ws-feature-events.md#local-check-sync-command) |
| Duplicate wake into a SQLite journal | [One-device reconnect](delivery/README.md) | [Signed events and cancellation](delivery/README.md) |
| Hold, renewal, transfer notifications | Outside the matched comparison | Access and subscription checks |
| Push, expiry, cancellation and registration races | [Opt-in offline parking](kamailio/README.md) | [Synthetic gateway](../../../scripts/parking_wire.py) |
| Live and late branches, crossed answers, sibling cancellation | Outside this fixture | [13 fork cases](forks.py) |

Only the registered inbound dialog is timed. The functional checks use
synthetic identities, services and signaling. They do not establish media
quality, device delivery, desk-phone presence, trunk failover or full
deployment parity.

## Results

The release build before the [ntex migration](../../../docs/adr/ntex-listeners.md)
passed 75 scenarios per SDK, comprising 23 access, 13 parking, 13 fork
and 26 feature checks. The expanded reference passed 36 wire tests
including wake correlation, resume, cancellation, timeout,
Digest and Via privacy. These counts
describe different suites.

The first 100-call test at 20/s filled the default 64 transaction slots
after about 30 calls. The WS worker also waited for a read between queued
writes. With the [output wake-up and bounded configuration](../../../docs/adr/ws-access-load.md),
the same schedule passed on all four targets. The sweep uses 256 slots.
The individual runner retains 64 unless given `-TransactionsPerFlow 256`.

### Matched registered calls

On 2026-12-27, `./benchmarks/asbc/access/sweep.ps1 -RunId wsisolated
-Calls 100 -Rates 20 -Trials 2` exited 0. All eight runs completed 100
calls and delivered exactly 100 INVITEs, 100 ACKs and 100 BYEs each.
Each cell shows trial one and trial two in order. The second trial ran
the targets in reverse order.

| Target | Calls/s | WS requests/s | Setup p95 ms | Peak PSS MiB |
| --- | ---: | ---: | ---: | ---: |
| Kamailio | 19.13 / 19.13 | 57.40 / 57.40 | <4 / <4 | 28.68 / 28.67 |
| KSIP Rust | 19.08 / 19.06 | 57.23 / 57.18 | 16 / 16 | 19.74 / 19.68 |
| KSIP Go | 19.07 / 19.07 | 57.22 / 57.21 | 16 / 16 | 19.10 / 19.25 |
| KSIP C# | 18.96 / 18.97 | 56.87 / 56.91 | 48 / 52 | 30.64 / 30.21 |

This short, rate-limited test measures the cost of delivering calls to an
already registered client. Rust and Go used less proportional memory
here, while Kamailio answered faster. The separate
[UDP capacity experiment](../capacity/README.md) holds many more
transactions and samples the whole proxy container.

## Listener comparison

Save the existing access image **before** rebuilding with new listener
code. Both builds must support the same operator API and guest world.
The [runner](listeners.ps1) checks for different local image IDs and pins
both for the duration of the trial.

```powershell
docker tag ksip:bench-access ksip:bench-access-before-ntex
# After applying the change to the host
./benchmarks/asbc/access/build.ps1 -OnlyHost
./benchmarks/asbc/access/listeners.ps1 -RunId first
```

With separately named images use `-Baseline` and `-Candidate`. Run on
an otherwise idle host. Results go to `results/listeners/<RunId>/`
under the ASBC benchmark directory. The [probe](listeners.py) runs a
fresh server for each policy and image. It measures 100 sequential
authenticated queries for an unregistered user, each over a new HTTP
connection. Every query must return 412 and leave the WS client silent.
It then times 31 upgrades alongside an existing connection, samples
server threads and process-tree PSS with all 32 open, and checks 64
rounds of CRLF keepalives on every connection. Round latency includes
the Python client sending and receiving all 32 messages.

A separate server receives 210 calls on one registered flow at 30
calls/s with 512 transaction slots. The driver checks 630 ordered
requests and the SIPp response times. This fixed offer measures setup
latency and delivery under the same load. It cannot demonstrate maximum
throughput. Use `-Reverse` to run the candidate first.

### Results on 2026-12-27

On the Linux amd64 Docker host, the previous access image was
`50b3e1d70af9` and the final candidate was `426cc46d76da`. Both used
the same guest for each comparison. The candidate ran first, in C#, Go,
Rust order. All six runs completed 210/210 calls. The 32 open connections
used **42 server threads before and 12 after** across all three guests.
PSS rose by 1.71–2.11 MiB with those connections open.

| Guest | Build | HTTP queries/s | Upgrade p95 ms | 32-flow PSS MiB | Keepalive round p95 ms | SIP requests/s | INVITE p95 ms | Call peak PSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust | Previous | 48.62 | 12.254 | 18.15 | 1.443 | 87.03 | 16 | 20.54 |
| Rust | ntex | 193.96 | 0.932 | 20.26 | 0.689 | 87.03 | 12 | 22.66 |
| Go | Previous | 48.90 | 12.961 | 17.54 | 1.860 | 86.99 | 16 | 20.40 |
| Go | ntex | 194.51 | 0.855 | 19.49 | 0.532 | 87.03 | 12 | 21.94 |
| C# | Previous | 48.94 | 12.877 | 29.62 | 1.427 | 86.23 | 108 | 80.04 |
| C# | ntex | 194.42 | 0.797 | 31.33 | 0.497 | 83.80 | 292 | 81.47 |

The first ntex build still slept for 5 ms in the SIP owner after each
batch. In that trial the previous and new builds both took 16 ms at p95
for Rust and Go. The final build wakes on WebSocket events while waiting
up to 5 ms for other work. The 4 ms difference in the table is one SIPp
clock step. The HTTP probe measures a local negative registration lookup,
including authentication and owner handoff. It does not time delivery of
a notification.

C# varied enough to warrant two more pairs. With the previous build first,
its INVITE p95 was 136 ms against 108 ms for ntex. With ntex first, the
previous build took 60 ms against 76 ms for ntex. All 840 additional
calls succeeded. The three pairs show no consistent C# speedup. The
experiments do not establish that KSIP sustains more calls than Kamailio.

### Kamailio and the three SDKs after migration

```powershell
./benchmarks/asbc/access/sweep.ps1 -RunId ntexmatched -Calls 210 -Rates 30 -Trials 2 -TransactionsPerFlow 512
```

Both passes used the same SIPp schedule. The second reversed target order.
All 1,680 calls succeeded and the registered clients received 5,040 ordered
INVITE, ACK and BYE requests. Each cell gives the two runs in order.

| Target | Requests/s | INVITE p95 ms | Peak process PSS MiB |
| --- | ---: | ---: | ---: |
| Kamailio | 87.15 / 87.16 | <4 / 4 | 32.37 / 32.38 |
| KSIP Rust | 87.04 / 87.00 | 12 / 12 | 22.66 / 22.57 |
| KSIP Go | 87.04 / 87.09 | 12 / 12 | 22.01 / 21.98 |
| KSIP C# | 86.71 / 83.36 | 64 / 300 | 81.18 / 81.32 |

The first Kamailio p95 fell below SIPp's 4 ms resolution. Rust and Go
used less proportional memory than Kamailio in this profile. Kamailio
answered faster. C# had the highest peak memory and the most variable
setup latency. The offered rate limits throughput in this test.
