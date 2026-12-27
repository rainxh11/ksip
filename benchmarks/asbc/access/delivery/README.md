# Opt-in offline wake delivery comparison

Run from the repository root using PowerShell 7 and the existing KSIP access
images and component artifacts:

```powershell
foreach ($target in 'kamailio','rust','go','csharp') {
    ./benchmarks/asbc/access/delivery/run.ps1 -Target $target
}
```

No builds or shared build caches are used. Each run has its own read-only,
network-disabled Linux container and loopback-only HTTP receiver. The receiver
commits call events to a temporary SQLite database before responding; each
operation reopens the database. It stores one record per event type and
Call-ID, and the test sends an additional HTTP request with the same identity
to check deduplication. Kamailio receives the same persisted token on replay.
The test-only replay is excluded from the KSIP fixture's proxy request count;
actual proxy retransmission counts are checked by the original parking suite.
The database is deleted with the temporary container filesystem. This checks
committed records across database connections, not a receiver process restart,
host crash, power loss, permanent storage or exactly-once delivery.

The Kamailio case covers an offline call, duplicate INVITE, a single proxy wake,
webhook replay, confirmed replacement REGISTER and INVITE/200/ACK/BYE/200.
KSIP runs the existing 13-case parking suite for each component, including
CANCEL, late registration, timeout, quotas, reconnect and a complete dialog.
The KSIP receiver verifies the existing synthetic HMAC on every HTTP request.
The reference sends form data and has a different token and cancellation
contract; the common assertions do not imply identical wire protocols. No real
push provider, device, external network, account or credential is involved.
No media, restart recovery, cross-node behavior or production readiness is
established. Existing images and WASM artifacts must match the source being
investigated; this runner does not rebuild or verify their provenance.

On 2026-12-27 the four target commands above passed on existing local images:
Kamailio one matched dialog, and Rust, Go and C# 13 parking scenarios each.
These are synthetic integration results, not broader phase acceptance.
