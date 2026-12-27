# Bound transaction retention per proxy

## Decision

The operator can set `max_transactions` under `[proxy]`. Omission keeps
the original 1,024 limit. Valid values are 1 through 16,384 inclusive.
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

## Alternatives

Early eviction or shorter retransmission windows would change replay and
late-response handling. They are excluded. The queue, worker limits,
timers, relay authorization and isolation of each Wasm invocation retain
their existing semantics. See the [capacity experiment](../../benchmarks/asbc/capacity/README.md).
