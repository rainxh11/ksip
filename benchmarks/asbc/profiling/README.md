# Isolated ASBC instruction profiling

This lab runs the real stateful ASBC SIPp INVITE/ACK/BYE scenario against
Asterisk and a KSIP binary under Valgrind Callgrind 3.24.0. It uses a private
`172.29.241.0/24` network, no published ports, synthetic identities, and a
separate Compose project. Check local Docker networks for overlap first. It is
not a throughput benchmark: instrumentation changes performance substantially.

Prerequisites: local `desktop-linux` Docker context, `ksip-dev:0.2.2`,
`ksip:benchmark-local`, `ksip:benchmark-driver`, the pinned Asterisk image,
and existing `../results/build/{rust,go,csharp}.wasm` components. Run from
PowerShell at the repository root:

```powershell
docker --context desktop-linux build -t ksip:asbc-profile -f benchmarks/asbc/profiling/Dockerfile benchmarks/asbc/profiling
./benchmarks/asbc/profiling/build.ps1 -Revision HEAD
./benchmarks/asbc/profiling/run.ps1 -Guest rust -Calls 200 -Rate 5
docker --context desktop-linux run --rm -v "${PWD}/benchmarks/asbc/profiling:/profile" --entrypoint sh ksip:asbc-profile -c 'python3 /profile/flame.py /profile/output/rust/callgrind.1.1 /profile/output/rust/cold.svg > /profile/output/rust/cold-top.txt; python3 /profile/flame.py /profile/output/rust/callgrind.1.2 /profile/output/rust/steady.svg > /profile/output/rust/steady-top.txt'
```

The Forge build uses an archive of the specified committed revision, a private
Docker target and dependency volumes and release optimization with symbols and
debug line tables. It releases the target volume and retains the dependency
volume for offline use. It does not include uncommitted changes. To
profile a patched binary, build it with Forge 0.2.2 in Linux Docker using
`CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=1`, then pass
`-Binary <path-to-symbol-bearing-linux-musl-ksip>` to `run.ps1`. Record the
binary hash and source state. Use `-Label optimized` to keep the second run in
`output/rust-optimized/` alongside the original. The runner records both
executable and component hashes with each new profile.
Never compare different binary builds as though
they were identical.

The runner dumps cold startup after the listener starts, zeros counters, then
records the call workload. The latter includes the first guest invocation, so
it is not a strictly warmed-only profile. SIPp checks 200 INVITE responses and
BYE responses in the example; ACK has no response. It does not independently
count requests at the upstream, and does not test other SIP behaviors. Results
and potentially large raw profiles are ignored under `output/`. Each run
overwrites its guest's files. Calls and rates are bounded in the runner.

`--separate-callers=8` records each instruction's function and up to eight
caller contexts. The SVG widths represent **guest and host user-space
instructions**, not elapsed time, hardware CPU cycles, or latency; contexts
are truncated, inlining affects attribution and some Wasmtime JIT addresses
are unresolved. Frames can be inspected with SVG tooltips. The renderer sums
only self costs and checks can compare its total against the Callgrind
`summary:` line. The cold and call dumps are identified by their `Trigger:`
header, not guaranteed part numbers if collection settings change. Outputs
can include synthetic signaling and local paths; inspect before sharing.

The runner owns only its named Compose project and output directory. It refuses
to reuse an active project and tears down its own containers and network. If
the Docker daemon stops responding, cleanup may not finish: inspect the exact
project and its resources after recovery, coordinate with other active labs,
and never prune unrelated projects or dependency stores.

## Measured instruction profiles · 2026-12-27

All five profiles completed with zero failed SIPp calls. In each case the
sum of self costs rendered into the flamegraph matched the Callgrind
`summary` field. The first Go attempt interrupted by Docker was discarded.
Both Rust profiles used the same guest and Asterisk scenario. Different
SDKs use different components. Only the paired rows are directly comparable.

| Profile | Calls | Offered/s | Instructions | Instructions/call |
| --- | ---: | ---: | ---: | ---: |
| Rust before | 200 | 5 | 587,554,115 | 2,937,771 |
| Rust after | 200 | 5 | 361,853,738 | 1,809,269 |
| Go before | 200 | 5 | 584,260,449 | 2,921,302 |
| C# before | 50 | 1 | 475,923,105 | 9,518,462 |
| C# with GC memory conservation | 50 | 1 | 476,610,764 | 9,532,215 |

### Native processing

The Rust rerun used the server through `45d85b8` and reduced user-space
instructions by 38.4%. This comparison includes parser, receive-loop
and transaction changes, plus concurrent project development.
It does not attribute the whole reduction to one function. The later
peer-rate option and endpoint correlation changes are outside this pair.

| Self cost | Original Rust | Optimized Rust | Original Go |
| --- | ---: | ---: | ---: |
| Byte comparisons (`memcmp`) | 119,696,824 | 42,413,250 | 119,639,837 |
| Slice search (`memchr_aligned`) | 51,124,144 | 25,526,224 | 51,124,144 |
| Transaction timer (`Engine::tick`) | 41,427,127 | 8,744,260 | 40,139,580 |
| Datagram parsing | 38,412,345 | 39,796,685 | 38,412,345 |
| Via validation | 30,992,508 | 14,810,135 | 30,992,508 |

Parsing still accounts for 11.0% of the optimized total. Native endpoint
correlation and successful dialog ACK matching together cost another
18.4 million instructions. The next change reused the compact transaction
summary to reject unrelated candidates before accessing retained messages.
A fingerprint can only eliminate a candidate. A match still needs the
full key, peer and transaction checks.

### C# initialization

The widest stack went through Wasmtime `memory_fill` to an address that
`nm` and `addr2line` resolved to musl `memset`. It accounted for 315,747,583
instructions (66.34%). The experiment added `-p:KsipConserveMemory=true`
to the NativeAOT proxy build in an isolated copy, ran the same WASI adapter
and passed the new file with `-Component <path> -Label conserve`. The
`memset` count was identical. The option remains disabled. These counters
do not show that memory clearing took 66% of wall time. The server still
isolates guest state in a fresh Store for each invocation.

| Symbol-bearing Linux executable | SHA-256 |
| --- | --- |
| Original | `59c9d4d055ec7f21d0fffb37cbcadaaa42c73cca6b49a72a130d6b145907a4d6` |
| Optimized | `2fdd7d0125216f92cda0f71591a7591838f35e2aafc4e191f234898bb3b413b4` |

See the [uninstrumented capacity tests](../capacity/README.md) for sustained
rates, losses and memory. The SVGs and raw counters stay under ignored
`output/` directories.
