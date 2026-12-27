# Optional serial retry after an upstream failure

## Decision

Keep the serial group's existing 503 behavior by default. An operator
may additionally accept a matched primary 408 or 500 as a reason to try
the reserved second branch. Both peers must be appropriate for the same
request. This flag belongs to host configuration and does not change the
application JSON, its digest or the routing ABI.

```toml
[proxy.group]
alternate = "127.0.0.12:5060"
serial_domain = "asterisk-a.invalid"
parallel_domain = "parallel.lab.invalid"
serial_failure_retry = true
```

The [complete test configuration](../../benchmarks/asbc/serial/native.py)
specifies a trusted source, primary peer and distinct target domain.
The guest must grant the serial destination. The native transaction owner
correlates the response and acknowledges a negative final on the original
branch. It starts the alternate at most once. Cancellation, a successful
answer or a completed group prevents a new attempt.

## Safety and limits

A locally generated timeout does not prove the primary stopped processing
the request. Retrying it could ring two endpoints. The router returns a
timeout to the caller and keeps the backup idle. This intentionally
restricts failover compared with policies that repeat unanswered calls.

This option is limited to a fixed, signaling-only pair. It does not change
parallel forks, redirects, dispatcher health selection, registration or
media processing. Remove the flag and restart to restore the original
failure list. See the [four-router test](../../benchmarks/asbc/serial/README.md)
for branch, ACK, cancellation and timeout evidence.
