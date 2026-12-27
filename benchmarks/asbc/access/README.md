# Registered WebSocket access

[Build](#build) · [Run](#run) · [What is measured](#what-is-measured) · [Wire coverage](#wire-coverage) · [Results](#results)

This profile measures calls from a trusted UDP peer to one authenticated
WebSocket client. It uses the same SIPp scenario and client implementation
for Kamailio 6.0.1 and KSIP with Rust, Go and C# components. For multi-minute
UDP load and the 10,000 calls/s overload test see the
[capacity sweep](../capacity/README.md).

For calls after a password change, account suspension and recovery, use the
[PostgreSQL and Digest trial](directory/README.md).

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

The release build passed 70 scenarios per SDK, comprising 23 access,
13 parking, 13 fork and 21 feature checks. The expanded reference passed
29 wire tests including wake correlation, resume, cancellation, timeout,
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
