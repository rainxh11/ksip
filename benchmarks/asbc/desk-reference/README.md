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

The script requires the existing `ksip:bench-access-kamailio` image, built by
the adjacent access fixture. It mounts these files and the public `lab` wire
helpers read-only, runs without networking other than loopback, and uses a
read-only filesystem and ephemeral `/tmp`. It does not build an image, use a
shared cache, publish ports, or contact external services. The image must
contain Kamailio 6.0.1, Python 3, and the `auth`, `htable`, `tm`, `rr`,
`pv`, `textops`, `siputils`, `maxfwd`, and `sl` modules. The runner verifies
that it is in Docker and that `lo` is its only network interface.

## Evidence

On 2026-12-27, `./benchmarks/asbc/desk-reference/run.ps1` exited 0 using
`ksip:bench-access-kamailio` image ID
`sha256:486c03d1f551665565dfd43ed8abebaa49e4f95de6d7908d9b623367e3a78c60`.
The image reported Kamailio 6.0.1. The real UDP checks passed:

- SHA-256 Digest registration; wrong password, unregistered source, wrong
  source port, foreign domain, unauthorized target, unsupported events,
  disabled feature event, and forged trust-header rejection.
- Initial `dialog` and `presence` subscriptions, cached retransmission,
  provider/phone tag, source-port and Call-ID denials, NOTIFY/200, refresh,
  unsubscribe and final terminated NOTIFY for each package.
- Early NOTIFY before the SUBSCRIBE response; unregister and subsequent
  re-register blocking an old NOTIFY; and an unanswered peer producing 408.

No wire payloads or generated secrets are printed. Intermediate runs also
exposed a Digest challenge flag error and a stale pseudo-variable check; both
were corrected before the passing run.

## Differences and limitations

This is not a complete match for `lab/desk-phones/probe.py`. The test binds a
single fixed source port for one account and pins one event-peer port. It does
not register Bob or Carol, provide a general registrar, validate concurrency,
enforce independent subscription expiration, or clean up completed dialog
state based on NOTIFY termination. Subscription state instead has a fixed
90-second table expiry, registration expires after at most 60 seconds, and
the test transaction timeout is 3 seconds. It does not check the original
probe's full 32-second retry schedule or byte-identical original Via: Kamailio
may add received/rport parameters. REGISTER ordering and replay protection are
not equivalent to the native registrar. In particular, transaction lookup is
performed before subscription revision validation: an old cached SUBSCRIBE
retransmission after unregister/re-register may still receive a cached reply;
this case must not be counted as passing the probe's no-resurrection gate.
The fixture is single-worker and does not establish atomicity under concurrent
requests. Spoofed replies, CSeq ordering, expiry races, quota exhaustion,
restarts, and production interop are not covered. Do not deploy this profile
or treat its htable script as a security design.
