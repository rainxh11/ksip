# Directory-backed registration

Follow the [access build steps](../README.md#build), then run from the repository root in PowerShell 7.

```powershell
./benchmarks/asbc/access/directory/run.ps1 -RunId directory1 -Calls 100 -Rate 20
```

Use a fresh run ID. To select a subset, append `-Targets rust,go`. Results go to
`benchmarks/asbc/results/directory/<RunId>/`. Each target runs alone. A failed
call count stops the suite and leaves the failed trial's JSON for diagnosis.

## Two tenants and offline wake

Use this profile to check whether a call survives a disconnect while another
tenant stays registered on the same router. It also measures calls on the
replacement connection after a successful wake.

```powershell
$driver = './benchmarks/asbc/access/directory/run.ps1'
& $driver -Integrated -RunId tenants1 -Calls 100 -Rate 10 -TransactionsPerFlow 512 -Targets csharp,go,rust,kamailio
& $driver -Integrated -RunId tenants2 -Calls 100 -Rate 10 -TransactionsPerFlow 512
```

| Step | Required result |
| --- | --- |
| Register two WebSocket clients | Swapped tokens get 403. Each correct identity answers its own SHA-256 Digest challenge. |
| Call both tenants | Both dialogs complete. Mixing the user and tenant sends no INVITE or wake to either device. |
| Disconnect the first client | Its registration lookup returns 412 even while the other tenant is online. |
| Cancel the first offline call | The PBX receives 200 for CANCEL and 487 for INVITE. A late authenticated registration cannot resume it. |
| Repeat without cancellation | A new confirmed registration receives the original call. The second tenant receives no branch. Duplicate INVITEs produce one wake per call in the SQLite journal. |
| Use the replacement | Management, notifier failure and recovery, SDP, denied destinations and SIPp run against the same process and policy. |

The first account uses the scoped PostgreSQL reader. The second uses an
independent, random credential so the reader's grant stays narrow. Only the
first account is a push and command target. The signed KSIP gateway uses the
SIP domain as its tenant and the qualified address as the recipient. The
reference has one synthetic device and a five-second registration recheck.
Its local wake token and KSIP's signed callback use different wire formats.
The receiver commits to temporary SQLite storage before replying. No mobile
provider is contacted. The [delivery test](../delivery/README.md) also
replays HTTP submissions.

Only the final SIPp window contributes to throughput and PSS. To check
audio on both registrations, run the
[shared trunk trial](../../media/bridge/README.md#two-tenants-on-one-trunk).

### Paired runs at 10 calls per second

All 800 calls completed. The two values in each cell follow the command
order above. C# ran first in the first pass and last in the second. Each
pass delivered 100 INVITEs, 100 ACKs and 100 BYEs per router. The rate
includes the final drain. Peak PSS covers the router process tree alone.

| Router | WS requests/s | Setup p95 (ms) | Peak PSS (MiB) |
| --- | ---: | ---: | ---: |
| Kamailio | 29.33 / 29.34 | <4 / 4 | 33.76 / 33.83 |
| KSIP Rust | 29.31 / 29.31 | 12 / 12 | 22.57 / 22.57 |
| KSIP Go | 29.30 / 29.32 | 12 / 12 | 22.11 / 21.93 |
| KSIP C# | 29.20 / 29.21 | 48 / 48 | 33.37 / 33.29 |

SIPp reports setup times in about 4 ms increments. The offered load limits
the rates here. Rust and Go used about a third less memory than Kamailio
on this workload. Kamailio answered faster in both passes.

### Higher load

The first attempt at 30 calls/s completed 210 calls apiece on Kamailio,
Rust and Go. The C# listener did not open during that sweep. The harness
now renews the short lease during startup using fresh PostgreSQL reads.
The cause of the startup failure was not confirmed. On a separate attempt
C# completed 73 of 210 calls, with 137 failures and a 2,100 ms setup p95.
The run stopped on that failure.

After the paired 10 calls/s trials, a fresh sweep completed **840/840**
calls. Use this command to reproduce the seven-second offer.

```powershell
./benchmarks/asbc/access/directory/run.ps1 -Integrated -RunId tenants30 -Calls 210 -Rate 30 -TransactionsPerFlow 512
```

| Router | Calls | WS requests/s | Setup p95 (ms) | Peak PSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Kamailio | 210/210 | 87.17 | 4 | 36.80 |
| KSIP Rust | 210/210 | 87.13 | 12 | 24.11 |
| KSIP Go | 210/210 | 87.09 | 12 | 23.61 |
| KSIP C# | 210/210 | 83.78 | 280 | 83.11 |

C# took longer to drain and varied across attempts. A clean retry does
not establish repeatable capacity. Compare with the separate
[single-tenant trials](../README.md#kamailio-and-the-three-sdks-after-migration).

## Trust and lifetime

A disposable PostgreSQL 17.7 instance listens only on a Unix socket. The
container and the test client have no network interfaces beyond loopback.
Keep the socket volume private. Its local trust rule lets anyone with access
assume either test role. The driver verifies that the read role cannot
select the base table or change account status. A separate controller can
disable or rotate only the test account. PostgreSQL generates fresh random
credentials on startup and each change. Data and credentials live in tmpfs.

1. Look up the browser account by tenant, full SIP URI and device class.
   Decoy rows in the base table must stay invisible to the scoped reader.
2. Introspect the browser token. A synthetic UDP registrar challenges the
   proxy and independently verifies the SHA-256 Digest response, nonce,
   URI, CSeq increment and Contact before returning 200.
3. Rotate the credential and repeat on the same running router. Disable
   the record and require 403 with no authenticated retry. Re-enable it
   with another new credential and require 200.
4. Replace the test registrar with SIPp on its trusted port. Run the
   [registered call scenario](../README.md#what-is-measured) on the same WS flow.

KSIP consumes mode-0600 snapshots published by the driver. The six-second
lease limits stale use. Disabling an account stops publication and the test
waits for expiry. During startup and load the driver renews every two seconds. The
[Kamailio helper](../kamailio/README.md) queries the reader at challenge
time. Guests have no database credentials. This checks fresh REGISTERs with
distinct Call-IDs. It does not measure immediate revocation, same-Call-ID
refresh sequencing or the cost of a live PBX.

## Combined signaling trial

```powershell
./benchmarks/asbc/access/directory/run.ps1 -Combined -RunId combinedAccess
```

Use the same router process and WebSocket throughout. Before registration,
the local [management command](../../../../docs/adr/ws-feature-events.md#local-check-sync-command)
must return 412. After credential recovery, the same command must queue one
`check-sync` event on the confirmed WebSocket without forwarding the bearer
secret or internal binding metadata. The browser acknowledges the message,
then asks for its feature settings. The notifier checks
the authenticated tenant and user and the service token. It discards the
first SUBSCRIBE and requires an identical UDP retry from the same socket
before answering. The retry must keep the original credentials, branch
and sequence. This exercises packet loss at one fixed notifier. A NOTIFY for a
different event ID must stay off the WS flow. The valid notification must
arrive and its 200 must return to the notifier.

On 2026-12-27, the command-enabled rerun at 20 calls/s with a 512
transaction limit completed 200/200 calls on each router. The WebSocket
received exactly 200 INVITEs, 200 ACKs and 200 BYEs per target after
the command. Other functional tests ran concurrently for part of this
check. Use it to verify signaling, not to rank throughput.

The [second notifier trial](../notifier_failover.py) uses a fresh subscription
for each outcome. It runs on the same authenticated flow before any load.

| Primary response | Required outcome |
| --- | --- |
| 403 | Final refusal. No packet reaches the backup. |
| 408, 503 or silence | The second notifier receives a new branch with the same Call-ID, CSeq, user and tenant. It accepts and exchanges NOTIFY. A late response and a notification from the primary cannot take over. |
| 500 followed by backup 500 | Return failure. Neither endpoint receives another attempt. |

The KSIP runs additionally check that early NOTIFY and a rejected refresh
prevent a provider change. See the [host configuration](../../../../docs/adr/ws-feature-events.md#initial-subscription-failover)
for timing, isolation and provider state requirements.

Calls to 101 and 999 must stay off the PBX socket. Calls to 100 exchange
a PCMU offer and answer and finish with ACK, BYE and 200. The inbound
SIPp run then tags each original Via branch and checks every INVITE, ACK
and BYE at the WS client for disclosure of the original branch or PBX Via
address. Both implementations support this single-hop trial. Kamailio
substitutes a placeholder and restores the Via on replies. KSIP removes
the lower Via and maintains its own mappings.

Both routers also substitute local Contact aliases on initial INVITEs
and replies. The outbound test checks the URI on each leg. During inbound
load the WS client requires the local alias and SIPp checks the
tenant-qualified Contact in every 200 response to INVITE. Each side must
finish ACK and BYE on its original route. See the [reference behavior](../kamailio/README.md#opt-in-via-and-contact-privacy)
for the exact addresses and limits.

These checks exclude other headers, SDP privacy, RTP, NAT traversal and replicated state.
The timer starts after subscription and the outbound dialog. Do not use
these measurements as the throughput of registrations or notifications.

In the 100-call run at 20 offered calls/s, each router delivered exactly
300 requests after the successful outbound call and two denied attempts.

| Target | WS requests/s | Setup p95 (ms) | Peak PSS (MiB) |
| --- | ---: | ---: | ---: |
| Kamailio | 57.41 | <4 | 30.50 |
| KSIP Rust | 57.24 | 16 | 20.04 |
| KSIP Go | 57.19 | 16 | 19.23 |
| KSIP C# | 56.80 | 52 | 31.07 |

### Pressure and teardown

Rebuild the access host with `./benchmarks/asbc/access/build.ps1 -OnlyHost`
before running the larger budget. These two experiments offer 200 calls per
target in ten seconds. Both span multiple credential publications.

```powershell
$driver = './benchmarks/asbc/access/directory/run.ps1'
& $driver -Combined -Calls 200 -Rate 20 -TransactionsPerFlow 512 -Targets csharp,go,rust,kamailio -RunId teardown512
& $driver -Combined -Calls 200 -Rate 20 -TransactionsPerFlow 256 -Targets csharp,go,rust -RunId teardown256 -CheckTeardownLimit
```

The first command requires a clean run. The second deliberately fills the
KSIP transaction budget. It requires SIPp to report 128 completed calls
and 72 failures on each target, and the WS peer to count exactly 128 of
each request. A dropped BYE fails that check. The JSON retains
`clean: false` for each overloaded trial. Never include these trials in
a successful throughput average.

| Router | Completed with 512 KSIP slots | WS requests/s | Setup p95 (ms) | Peak PSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Kamailio (unchanged) | 200/200 | 58.69 | <4 | 30.30 |
| KSIP Rust | 200/200 | 58.58 | 16 | 21.36 |
| KSIP Go | 200/200 | 58.60 | 16 | 20.96 |
| KSIP C# | 200/200 | 58.38 | 64 | 78.64 |

These are short functional runs on a shared development host with other
validation work in progress. See the [admission and teardown changes](../../../../docs/adr/ws-access-load.md#admission-and-teardown)
for the original failures and operating limits.

## Directory-only trial

At 20 offered calls/s, each target completed 100 calls after rotation,
disable and recovery. Timing excludes registration. PSS covers the router
process tree and excludes PostgreSQL, the Python helper and SIPp.

| Target | WS requests/s | Setup p95 (ms) | Peak PSS (MiB) |
| --- | ---: | ---: | ---: |
| Kamailio | 57.34 | 0 | 29.40 |
| KSIP Rust | 56.22 | 16 | 19.50 |
| KSIP Go | 57.24 | 16 | 18.66 |
| KSIP C# | 56.92 | 92 | 72.25 |

Zero is below the timer resolution. This one short trial checks correctness.
Use the [UDP capacity results](../../capacity/README.md) for longer runs on a different path.
