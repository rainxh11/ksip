# Directory-backed registration

Follow the [access build steps](../README.md#build), then run from the repository root in PowerShell 7.

```powershell
./benchmarks/asbc/access/directory/run.ps1 -RunId directory1 -Calls 100 -Rate 20
```

Use a fresh run ID. To select a subset, append `-Targets rust,go`. Results go to
`benchmarks/asbc/results/directory/<RunId>/`. Each target runs alone. A failed
call count stops the suite and leaves the failed trial's JSON for diagnosis.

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
waits for expiry. During load the driver renews every two seconds. The
[Kamailio helper](../kamailio/README.md) queries the reader at challenge
time. Guests have no database credentials. This checks fresh REGISTERs with
distinct Call-IDs. It does not measure immediate revocation, same-Call-ID
refresh sequencing or the cost of a live PBX.

## Combined signaling trial

```powershell
./benchmarks/asbc/access/directory/run.ps1 -Combined -RunId combinedAccess
```

Use the same router process and WebSocket throughout. After credential
recovery the browser asks for its feature settings. The notifier checks
the authenticated tenant and user and the service token. A NOTIFY for a
different event ID must stay off the WS flow. The valid notification must
arrive and its 200 must return to the notifier.

Calls to 101 and 999 must stay off the PBX socket. Calls to 100 exchange
a PCMU offer and answer and finish with ACK, BYE and 200. The inbound
SIPp run then tags each original Via branch and checks every INVITE, ACK
and BYE at the WS client for disclosure of the original branch or PBX Via
address. Both implementations support this single-hop trial. Kamailio
substitutes a placeholder and restores the Via on replies. KSIP removes
the lower Via and maintains its own mappings.

These checks cover Via privacy on inbound call requests. They do not
cover every header, SDP privacy, RTP, NAT traversal or notifier failover.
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
