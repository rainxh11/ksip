# C# component feasibility

C# remains experimental. Six opt-in profiles use the restricted clock linker.
The diagnostic profile accepts local replies only. The proxy profile also
allows stateful UDP routing in an isolated lab.

## Fixed UDP media policy

The opt-in `csharp-media` profile uses the same restricted clock linker,
UDP routing contract and execution limits as `csharp-proxy`. It requires a
single fixed upstream, trusted ingress and a native `[media]` configuration.
Only an SDP offer in the initial INVITE is in scope. The native host owns
RTPengine control, SDP handling and session cleanup. The guest can propose a
logical target and gets no raw socket, media control or new WASI imports.

This profile rejects more than two workers, a queue above 16, guest edits,
external services, group routing, dynamic dispatch, reload, delayed
offer and media recovery. The [fixed browser bridge](fixed-browser-clock-profile.md)
can pin one browser and PBX for WebRTC. Keep the existing proxy profile for deployments
without media. To roll back, drain active calls, restore the previous host
and configuration together and verify the relay no longer has live sessions.
See the [four-target PCMU test](../../benchmarks/asbc/media/README.md).

## WebSocket access policy

The opt-in `csharp-access` profile runs a combined C# component on the existing
browser edge. Its startup contract requires the router, deferred admission and
resume, late-fork and live-fork interfaces. A missing mobile interface fails
activation. The default linker and the other C# profiles keep their original
restrictions. The access profile reuses the clock linker and the existing C#
memory, epoch and fuel bounds. It denies guest edits and service calls. The
guest may propose a target for WS, WSS or UDP. The access owner authenticates
the peer and checks the exact authorized target and transaction revision.

The configuration requires WebSocket access and limits workers to two, queue
capacity to 16 and pending registration capacity to 16. It excludes reload
and separate service, proxy and registrar modes. To change releases, drain
traffic and restart with the matching component and host configuration. Keep
the previous image and configuration together for rollback. This profile
does not establish production throughput, full PBX behavior or device delivery.

## Registered UDP desk phones

Use `profile = "csharp-desk"` under `[routing]` only with the received-UDP
registrar and a fixed private `event_peer`. This profile uses the plain
router world and the same read-only UDP runtime as the proxy. The registrar
authenticates the source and validates the exact target before forwarding.
The application cannot select the physical notifier or read credentials.
Registration remains native. At most two workers and 16 queued requests are
allowed. Edits, reload, remote services, cluster membership, persistence,
other transports and listener or DNS overrides are excluded. For rollback,
restore the strict profile and its compatible component together.

## Pinned dispatcher

Use the experimental `csharp-dispatch` profile for two private UDP members.
It requires the dns-pin build and a validated dispatcher. The operator
controls the member list and the host checks DNS answers against the
configured endpoints. The guest still proposes one logical route. It
receives no socket, DNS or operator access. The host pins established
dialogs across drain and health changes. The fixed proxy limits on workers,
queue size, editing, services, reload and CLI overrides apply. A static
fork group cannot be combined with this profile. For rollback, restore
the fixed `csharp-proxy` configuration without the dispatcher and restart.

## Stateful proxy decision

Use a separate `csharp-proxy` configuration with a fixed trusted ingress
and statically configured upstreams. The clock needed for .NET startup
grants no network authority. The host validates the requested logical
target, selects the configured peer and owns all retransmissions, forks
and teardown. No extra WASI imports are linked. All C# profiles reject
service calls and staged edits at invocation time. The diagnostic profile
cannot propose relay. Listener and DNS overrides cannot change the proxy trust
boundary. The existing strict and diagnostic profiles need no migration.

The [SDK guide](../../sdks/csharp/README.md) describes limits and commands.
The [acceptance ledger](../replacement-progress.md) records the real
Asterisk and controlled peer results. These cover a small synthetic
policy. They do not establish production performance, WebRTC support,
or general interoperability for .NET components.

## Initial feasibility

On 2026-12-21, the Bytecode Alliance `componentize-dotnet` 0.8.0-preview00011 SDK generated unedited bindings from the checked-in `wit/router.wit` with wit-bindgen 0.58.0 and compiled a C# NativeAOT component in pinned Linux .NET SDK 10.0.100. LLVM compiler package is 10.0.0-rc.1.26306.1 and the SDK downloads WASI SDK 29.0. The image digest and commands are recorded in `sdks/csharp/README.md`; NuGet versions and content hashes are locked. Native mock tests passed three cases; the component built to 2,284,024 bytes and `wasm-tools validate --features component-model` passed.

The output imports `ksip:routing/types@0.1.0`, `ksip:routing/host@0.1.0` and WASI 0.2.6 poll, error, streams, environment, exit, stdin, stdout, stderr, terminal interfaces, wall and monotonic clocks, filesystem types and preopens, and random. The host does not link these WASI interfaces and must not grant them by default. A deny-by-default `wasi-virt` 0.2.0 composition (upstream commit `ee89fc81d89cf30665c495a3a887ca6ed65b763b`, Forge v0.2.2, locked dependencies and no wasm-opt) produced a validated component with only the two KSIP imports. The default host exhausted 10 million fuel during initial .NET garbage collector reservation. A diagnostic host with 128 MiB memory, 100 million fuel and 500 ms epoch deadline advanced further but trapped at `wasi:clocks/monotonic-clock#now`, denied by the adapter. Guest-only `System.GC.ConserveMemory=9` produced the same clock trap in that diagnostic profile. Enabling clock pass-through in wasi-virt additionally imports `wasi:clocks/monotonic-clock@0.2.12`, `wasi:clocks/wall-clock@0.2.12` and `wasi:io/poll@0.2.12`. It requires the explicit restricted clock profile described below; strict mode continues to deny these imports. Native mocks and successful compilation do not prove runtime, sandbox, trap, or ABI conformance. The dedicated SDK Dockerfile checks WASI SDK 29.0 against SHA-256 `87d1d1a2879d139cdc624b968efad3d4a97b8078cdff95e63ac88ecafd1a0171`; NuGet dependencies use locked content hashes. This pins the downloaded inputs but does not substitute for an independent supply-chain audit.

References: https://github.com/bytecodealliance/componentize-dotnet and https://github.com/bytecodealliance/wasi-virt .

An explicit diagnostic runtime profile now provides genuine monotonic now/resolution while wall-clock and poll calls trap; no filesystem, environment, socket or stdio access is exposed. It uses 128 MiB aggregate, 100 million fuel and 500 ms epoch bounds, and is limited to two workers with no proxy or staged edits. Real component fixtures passed OPTIONS=200, UNKNOWN=405, TRAP, post-trap recovery and invalid initialization in Linux Docker debug and non-root Alpine/musl release diagnostics. The strict profile still rejects these imports. An isolated packaged SIPp lab with the rebuilt test component and `ksip:lab` image `4f9b981bcc5a` passed seven checks: readiness, three OPTIONS, three UNKNOWN, individual OPTIONS and UNKNOWN, trap and recovery. Strict profile rejected the same component under `--network none`. This packet-level result is limited to the diagnostic profile.
