# Phase-zero component host

The spike uses Wasmtime 48.0.12 with the `ksip:routing@0.1.0` WIT contract. It links only the explicitly defined KSIP host interface, with no WASI interfaces or ambient I/O. It creates a fresh store for each invocation, initializes it, and lends a single invocation-scoped context. Mutations and logging return unsupported, so the spike cannot stage or commit external effects. It is not connected to SIP routing.

Component bytes, initialization and request snapshots, linear memories, tables, host accessor calls and instructions are bounded. Fuel is not a wall-clock deadline. There is no production global memory or concurrency cap, signed artifact verification, instance pool, epoch interruption, capability policy, output validation, fallback or transaction generation management. Those remain later gates. A runtime error or trap discards the fresh store; guest-declared errors remain distinct. Link-time rejection denies any additional imports. This is a phase-zero feasibility spike, not an accepted production sandbox.

