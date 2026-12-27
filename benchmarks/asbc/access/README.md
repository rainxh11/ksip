# Registered WebSocket access

[Build](#build) · [Run](#run) · [What is measured](#what-is-measured) · [Wire coverage](#wire-coverage) · [Results](#results)

This profile measures calls from a trusted UDP peer to one authenticated
WebSocket client. It uses the same SIPp scenario and client implementation
for Kamailio 6.0.1 and KSIP with Rust, Go and C# components. For multi-minute
UDP load and the 10,000 calls/s overload test see the
[capacity sweep](../capacity/README.md).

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
| SHA-256 Digest retry, hold, renewal, transfer notifications | Outside the matched comparison | Access and subscription checks |
| Push, expiry, cancellation and registration races | Outside this fixture | [Synthetic gateway](../../../scripts/parking_wire.py) |
| Live and late branches, crossed answers, sibling cancellation | Outside this fixture | [13 fork cases](forks.py) |

Only the registered inbound dialog is timed. The functional checks use
synthetic identities, services and signaling. They do not establish media
quality, device delivery, desk-phone presence, trunk failover or full
deployment parity.

## Results

The release build passed 69 scenarios per SDK, comprising 23 access,
13 parking, 13 fork and 20 feature checks. The expanded reference passed
16 wire tests. These counts describe different suites.

The first 100-call test at 20/s filled the default 64 transaction slots
after about 30 calls. The WS worker also waited for a read between queued
writes. With the [output wake-up and bounded configuration](../../../docs/adr/ws-access-load.md),
the same schedule passed on all four targets. The sweep uses 256 slots.
The individual runner retains 64 unless given `-TransactionsPerFlow 256`.
