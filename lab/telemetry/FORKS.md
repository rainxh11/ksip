# Isolated fork observation checks

Run from the repository root in PowerShell with the prepared, read-only KSIP
binary and generation fixtures (no rebuild):

```powershell
docker run --rm --network none -v "${PWD}:/workspace:ro" -v ksip-cache:/cache:ro -v "${PWD}/.cache/homer/generations:/generations:ro" -w /workspace ksip-dev:0.2.2 sh -c 'cp /cache/forge-target/debug/ksip /tmp/ksip && python3 lab/telemetry/forks.py /tmp/ksip /generations'
```

Six fresh KSIP processes and synthetic identities exercise live winner,
upstream CANCEL, crossed 2xx, duplicate INVITE plus registration refresh,
registration after success, and two late-fork successes. Existing wire checks
assert branch targets, distinct Via branches, cancellation, ACK and teardown;
the added receiver independently decodes HEP, counts WebSocket INVITEs, checks
the INVITE retransmission and local OTLP trace correlation, and checks for
credential leakage. Live cases assert no push or deferred-wait span; parked
cases assert one wait and push span. The sink is a local OTLP/HTTP JSON
assertion server, not Tempo or a HOMER integration.

On 2026-12-27 the command exited 0: 6/6 cases passed, with respectively
20, 20, 26, 22, 14 and 27 call-related HEP captures. This provides partial
evidence for COR-02, COR-04, COR-05 and SIP-OBS-09, not complete acceptance.
The refresh uses a new REGISTER CSeq; exact REGISTER retransmission and its
trace outcome are not asserted. The checks do not prove failover, failed-send
capture semantics, or every ordering and trace outcome required by SIP-OBS-09.
The queued late-grant race is not covered: an attempted held-success case
failed waiting for `late-approved` because the normal generation fixture lacks
the race harness's grant control. It needs the race-specific fixture and a
separate run. Capture counts are observations, not fixed protocol guarantees.
