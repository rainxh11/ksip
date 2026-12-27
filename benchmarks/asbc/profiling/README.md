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
binary hash and source state. Never compare different binary builds as though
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
