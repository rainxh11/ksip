Run from the repository root:

```
docker compose -f lab/sipp/compose.yml up --build --abort-on-container-exit --exit-code-from sipp
docker compose -f lab/sipp/compose.yml down
```

The isolated runner waits up to 10 seconds for a local OPTIONS response, then runs five SIPp scenarios (three calls each) and bounded UDP assertions. It checks OPTIONS, exhausted hops, MESSAGE and extension-method 405 responses with Allow, compact headers, repeated Via order and identical response to the same datagram, malformed messages, ACK and nonlocal silence, and recovery. Synthetic response traces, SIPp logs, JSON results and JUnit XML are written to ignored `artifacts/sipp/`. A nonzero runner exit indicates failed assertions or timeouts. This checks stateless retransmission behavior, not transaction state. No ports are published.

SIPp is pinned to Debian package 1:3.7.3-2; its availability depends on Debian retaining that version. The fixed local request URI is `sip:health@localhost`. No requests are forwarded.
