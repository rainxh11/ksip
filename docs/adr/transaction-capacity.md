# Bound transaction retention per proxy

## Decision

The operator can set `max_transactions` under `[proxy]`. Omission keeps
the original 1,024 limit. Valid values are 1 through 32,768 inclusive.
The larger opt-in ceiling allows more than 16,384 entries to survive a
full retransmission window. A two-transaction call at 400 calls/s can
require roughly 25,600 entries over 32 seconds. Provision memory for the
actual message sizes and reserve room for in-dialog requests. Reduce
values above 16,384 before reverting to a build with the older ceiling.
When CDR is enabled the native dialog event stream limits the maximum to
4,096. The registrar-only configuration is unchanged. This field stays
outside guest configuration and a component reload cannot change it.

A call may own multiple transactions, including a BYE after the initial
INVITE. In the short answered UDP workload two retained transactions per
call can fill 1,024 entries after roughly 512 calls before expiry. A full
table can also prevent completion of a dialog that has already started.
Size this bound for measured transaction lifetimes, branches and in-dialog
requests, with room for bursts. A larger limit increases worst-case memory
and the cost of linear scans. Check CPU, failure rates and memory under
load before changing it. Restart with the previous configuration to revert.

## Admission before transaction allocation

Default per-IP UDP buckets refill at 100 new requests/s and 200 correlated
messages/s with two seconds of burst capacity. That protects protocol work
such as responses, ACK and BYE separately. A single SIPp source can hit
these limits even with free table entries.

For a controlled proxy deployment `[proxy].peer_request_rate` accepts
100–1,000. It applies to the IPs of `trusted_ingress` and `upstream`,
including other source ports on those IPs. Each IP gets the configured
new-request rate and twice that rate for correlated messages. If the IPs
coincide they share the same budgets. Traffic still has to pass the global
limits, pre-parse cap, endpoint and transaction authorization checks.
Other IPs retain the original rates. The override does not grant trust.
Use on isolated, source-filtered networks and account for peers behind NAT.
Remove the option and restart to restore the defaults.

## Alternatives

Early eviction or shorter retransmission windows would change replay and
late-response handling. They are excluded. The queue, worker limits,
timers, relay authorization and isolation of each Wasm invocation retain
their existing semantics. See the [capacity experiment](../../benchmarks/asbc/capacity/README.md).
