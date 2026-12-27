# Rust guest profile, 2026-12-27

The Linux Forge 0.2.2 symbol-bearing release build came from commit
`3e09e9fd834b45e21ee63bdd8db19c9e07e77780`; its SHA-256 was
`59c9d4d055ec7f21d0fffb37cbcadaaa42c73cca6b49a72a130d6b145907a4d6`.
The existing guest build records source commit
`ad179fd5158bb16273b5210ceb9937ab822d3e6f`. These differ, and the binary
is not the stripped `ksip:benchmark-local` image used for capacity results.

The 200-call Rust guest run at 5 offered calls/second started at
03:19:32.891 UTC and ended at 03:20:13.864 UTC. SIPp exited 0 with 200
successful and zero failed calls. Callgrind measured 587,554,115 self
instructions in the post-listener workload; renderer sum matched the raw
Callgrind summary. Cold startup and the workload were dumped separately.
The first guest invocation remains in the workload, and there was no separate
upstream packet-count assertion.

| Workload function | Self instruction share |
| --- | ---: |
| `memcmp` | 20.37% |
| `memchr_aligned` | 8.70% |
| transaction `Engine::tick` | 7.05% |
| `Message::parse_datagram` | 6.54% |
| `SipUri::parse` | 5.77% |
| `__libc_malloc_impl` | 5.56% |
| `valid_via` | 5.27% |
| `__libc_free` | 5.17% |

Cold startup instead showed Cranelift compilation and register allocation
among its leading functions. Candidate investigations are repeated header
comparisons and scanning, SIP parsing and allocation, and timer sweep work.
These are hypotheses to profile against a patched build and the same workload,
not demonstrated speedups. Instruction counts do not measure CPU time,
latency, throughput, or production readiness. The saved SVGs and raw data are
in the ignored `output/rust/` directory.

A subsequent Go run was interrupted by Docker Desktop becoming unavailable;
its outcome and exact load window are unverified. C# was not profiled. No
native product or SDK changes were made.
