# WebSocket output scheduling and transaction budgets

A registered user can receive calls while its socket is idle. Waiting on
a 30 ms read between every pair of writes delayed queued SIP messages.
On Linux each native WS or WSS connection now has one nonblocking eventfd.
A successful enqueue signals the connection owner. The owner waits on the
socket and eventfd below the TLS layer so the TLS and WebSocket decoders
can drain buffered input first. A wake drains at most 16 messages before
the owner checks input again. Queue size, read and write timeouts, per-flow
frame limits, handshake deadline and transport ownership stay unchanged.
The idle read timeout also bounds delay if a wake is missed.

## Sizing an authenticated flow

The access call owner used a fixed 64-transaction budget. INVITE and BYE
both occupy slots and the engine retains state to handle retransmissions.
A single hot flow can exhaust its budget even when few calls are in progress.
The optional setting below permits 1 through 512 transactions per flow.
Omit it for the existing 64-slot default. A new access call needs at least
two slots. A one-slot budget therefore admits no new calls.

```toml
# In an existing [access] table
max_transactions_per_flow = 512
```

Larger budgets increase retained memory and per-flow timer work. They do
not raise the global route, dialog, proof, registration or worker limits.
Use the smallest value that meets your traffic requirements and measure
under loss. Remove the setting before rolling back to a binary that does
not recognize it. Older builds with a 256-slot ceiling require a value at
or below 256.

## Admission and teardown

At 20 calls/s, a ten-second burst to one registered browser previously
filled 256 slots with 130 INVITEs and 126 BYEs on Rust and Go, leaving
four answered calls without a BYE. C# received 131 and 125. Increasing
the transaction budget alone to 512 exposed a separate limit after 170
calls. Each original INVITE and two aliases shared a 512-entry admission
check. Aliases could live for an hour after successful teardown.

Access legs now check the remaining transaction budget before forwarding
a new initial INVITE. They leave room for the new INVITE, its eventual BYE
and one BYE per established dialog or pending initial INVITE. The engine
returns 503 on exhaustion. The check only applies to new calls on these
single-branch legs. It cannot guarantee space for simultaneous crossed
BYEs, every possible refresh or unrelated in-dialog traffic.

After a transaction-validated BYE 2xx, the adapter removes the two aliases
identified by flow, direction, Call-ID and the pair of tags. A failed BYE
leaves both directions usable. Removing aliases does not release the
original INVITE, shorten retransmission timers or raise the alias limit.
Longer bursts can still reach the host's retained-original limit.

## Measurement boundary

The [access benchmark](../../benchmarks/asbc/access/README.md) uses
authenticated WS registration against a trusted loopback registrar.
Both timed fixtures use a direct successful response. The KSIP functional
suite separately challenges registration with SHA-256 Digest. Counting
Digest in one timing window would conflate two different workloads.
The matched path excludes media and push. Its process-tree PSS includes
the router's workers and excludes the synthetic client and SIPp.
