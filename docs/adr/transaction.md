# UDP transaction and two-branch lab routing

Status: phase-three lab slice, not a complete RFC 3261/6026 proxy.

The bounded native engine takes parsed messages, configured peer socket
addresses, monotonic milliseconds and revision-checked guest decisions; it
returns sends and route work without holding a lock across the guest. An
initial numeric user at the configured local domain can be relayed only for the
same user at the approved target domain and configured upstream sockets.
Transactions match magic-cookie branch, sent-by, method, CSeq, Call-ID and
From tag; every response also verifies its ordered Via identities. Dialogs pin
Contact targets and peer addresses and reject extra routes. This lab does not
claim public-Internet security or production readiness.

Single-branch behavior includes cached responses, retransmission suppression,
CANCEL, native non-2xx ACK and the configured 2xx ACK/BYE path. In the two-branch
mode each branch has its own Via, peer and transaction. Serial mode advances
only on an explicit 503, never on timeout. Parallel mode aggregates negative
finals after branches finish, prefers a 6xx, forwards 2xx responses and cancels
pending siblings. It preserves each accepted dialog's peer and Contact. Dormant
and completed branches are bounded; groups expire if their peers never finish.

The aggregation selection is a limited lab policy, not a complete implementation
of all RFC response selection and header-merging rules. Forks have at most two
configured peers; no dynamic discovery or alternate after ambiguous delivery.
TCP/TLS, general route-set grammar, durable transactions and arbitrary topology
remain out of scope. Timer C starts on the first provisional, resets on 101–199,
and is 181 seconds; its expiry sends CANCEL and allows a final-response grace
period. Matched late 2xx is forwarded while the transaction remains retained.
Dialogs expire after an hour in this lab. CANCEL recovery and exhaustive RFC
6026 accepted-state behavior still require independent interoperability evidence.

Registered endpoint routing uses the same engine through explicit host admission.
The host verifies the source binding and identity before dispatch and resolves
and revalidates both bindings immediately before committing a guest-approved
logical location target. The engine rechecks admission, revision, logical target,
contact URI and exact destination tuple, then pins that tuple and the dialog
contacts for the existing transaction lifetime. A stale source can be abandoned
without a reply. There is no guest-selected socket or per-pair engine. Host-side
registration policy and actual call interoperability require separate evidence.

Timer-path microbenchmark: `crates/transaction/examples/tick_bench.rs` creates
128 completed parallel groups, each with an 8192-byte cached response, and runs
2000 ticks at an unchanged time before the next deadline. In Linux Docker on an
AMD Ryzen 5 5600G (12 logical CPUs visible), Rust 1.99.1 and Forge 0.2.2, three
release runs before the timer change took 1,117,853 / 1,054,423 / 1,105,712 us;
three after took 1,624 / 978 / 1,744 us. Command inside the KSIP development
image: `forge run --offline --locked --release -p ksip-transaction --example
tick_bench`. These are synthetic idle-tick wall times with no load isolation,
not SIP throughput, latency, or production performance measurements. The
benchmark source can be copied into the baseline checkout to reproduce the
before/after comparison.
