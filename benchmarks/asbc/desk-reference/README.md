# Synthetic UDP desk-phone reference

This is a **partial**, independent Kamailio 6.0.1 comparison fixture, not a
production configuration or proof of KSIP acceptance. It exercises real SIP
transactions on container loopback. Its sole synthetic account is Alice;
Alice can watch Bob, and Carol and other targets are denied. The password is
randomly generated per run and exists only in ephemeral container storage.
No private configuration, network addresses, credentials, or captures are
used. This fixture does not run a benchmark.

From the repository root in PowerShell:

```powershell
./benchmarks/asbc/desk-reference/run.ps1
```

The runner exercises direct delivery, failover, then failover with a different
advertised port. The third run registers a Contact pointing at a second
listening socket. The proxy must keep that URI in the request line, send
NOTIFY only to the authenticated REGISTER source port and deny SUBSCRIBE
from the advertised port. This models port translation on loopback.
With failover enabled, the initial SUBSCRIBE can retry once on a second trusted
loopback provider after 408, 500, 503, or the three-second transaction timeout.
403 and in-dialog requests do not retry. The selected peer is retained for
NOTIFY and refresh, and registration expiry and revision are rechecked before
retry. This is a test fixture switch, not a production configuration surface.

The script requires the existing `ksip:bench-access-kamailio` image, built by
the adjacent access fixture. It mounts these files and the public `lab` wire
helpers read-only, runs without networking other than loopback, and uses a
read-only filesystem and ephemeral `/tmp`. It does not build an image, use a
shared cache, publish ports, or contact external services. The image must
contain Kamailio 6.0.1, Python 3, and the `auth`, `htable`, `tm`, `rr`,
`pv`, `textops`, `siputils`, `maxfwd`, and `sl` modules. The runner verifies
that it is in Docker and that `lo` is its only network interface.

## Evidence

On 2026-12-27, after the lifecycle changes, `./benchmarks/asbc/desk-reference/run.ps1` exited 0 using
`ksip:bench-access-kamailio` image ID
`sha256:486c03d1f551665565dfd43ed8abebaa49e4f95de6d7908d9b623367e3a78c60`.
The image reported Kamailio 6.0.1. The real UDP checks passed:

- SHA-256 Digest registration; wrong password, unregistered source, wrong
  source port, foreign domain, unauthorized target, unsupported events,
  disabled feature event, and forged trust-header rejection.
- Initial `dialog` and `presence` subscriptions, cached retransmission,
  provider/phone tag, source-port and Call-ID denials, NOTIFY/200, refresh,
  unsubscribe, final terminated NOTIFY and rejection of subsequent active
  NOTIFY for each package.
- Early NOTIFY before the SUBSCRIBE response; unregister and subsequent
  re-register blocking an old NOTIFY and cached SUBSCRIBE; subscription
  expiry blocking NOTIFY and cached SUBSCRIBE; and an unanswered peer
  producing 408.

No wire payloads or generated secrets are printed. Intermediate runs also
exposed a Digest challenge flag error and a stale pseudo-variable check; both
were corrected before the passing run.

On 2026-12-27 the early NOTIFY test first reproduced an unintended retry
after a primary 503. The corrected script retains a closed record after
failure and rejects later notifications. The same image passed
`./benchmarks/asbc/desk-reference/run.ps1` with exit 0 and 94 checks
(29 direct, 32 with failover, 33 with port translation). It checked each eligible
status, silence, disabled mode, 403, no second retry after backup failure,
backup NOTIFY and refresh affinity, in-dialog 503, late primary final and
NOTIFY, and unregister/re-register before a retry. These are synthetic UDP
transactions, not a native KSIP or live interop acceptance result.

## Differences and limitations

This is not a complete match for `lab/desk-phones/probe.py`. The test binds a
single fixed source port for one account and pins one of two event-peer ports. It does
not register Bob or Carol or provide a general registrar. It fences cached
SUBSCRIBEs with the stored registration revision and subscription deadline,
retains terminated records as tombstones, and uses a five-second window for
the final NOTIFY after successful unsubscribe. The lifetime is based on the
requested expiry. Refresh failure cleanup, negotiation of the provider
response and expiry race behavior are not established.
The subscription table also expires entries after 90 seconds of inactivity.
A fixed 64-admission lifetime budget bounds unique subscription entries;
a restart is required after exhausting it. This is deliberately unsuitable
for capacity benchmarking or production.

Registration expires after at most 60 seconds and the test transaction
timeout is 3 seconds. The probe does not check the original 32-second retry
schedule or byte-identical original Via: Kamailio may add received/rport
parameters. REGISTER ordering and replay protection are not equivalent to
the native registrar. The fixture is single-worker and does not establish
atomicity under concurrent requests. A primary early NOTIFY pins the
subscription and prevents retry on the backup. The failover scenarios omit
registration expiry during a pending transaction and concurrent retry races.
Spoofed replies, CSeq ordering, quota
exhaustion, restarts, and production interop are not covered. Do not deploy
this profile or treat its htable script as a security design.
