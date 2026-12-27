# Serial failover observation lab

Run from the repository root in PowerShell, with the existing binary and
component already built. The container has no network and mounts the shared
cache read-only; it performs no build or cache writes.

```powershell
docker run --rm --network none -v "${PWD}:/workspace:ro" -v ksip-cache:/cache:ro -w /workspace ksip-dev:0.2.2 python3 lab/observe-failover/run.py /cache/forge-target/debug/ksip /workspace/artifacts/proxy.wasm
```

The fixture adapts `lab/faults/fork-server.toml` to isolated loopback addresses.
Real UDP peers control a 503 on the first branch and 200 on the second, followed
by ACK and BYE. It verifies one received original INVITE and one egress INVITE
per branch, distinct transaction branches, the matching first-branch failure
ACK, and ordered HEP events with actual source and destination endpoints. It
independently decodes the HEP frames and checks the sanitized branch linkage.
It checks the wire URI rewrite, Via and Max-Forwards changes and confirms that
a synthetic private header and SDP body arrive at both peers unmodified while
they are absent from HEP. HEP masks URIs and Via identities and omits
Max-Forwards and SDP, so it cannot demonstrate their exact pre/post values.

This is partial evidence for SIP-OBS-08 and SIP-OBS-09: it does not exercise
SDP transformation, CANCEL, a failed local socket send, HOMER ingestion, or
real media. UDP socket send completion and receipt by these loopback peers do
not establish delivery guarantees elsewhere. It makes no full acceptance or
production-readiness claim. All identifiers and private values are synthetic;
the test writes temporary process configuration and logs only in the container.
