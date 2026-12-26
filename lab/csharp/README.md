# C# packaged SIP feasibility lab

Build the example with the test trap and compose it with explicit clocks as documented in `sdks/csharp/README.md`, producing `artifacts/csharp-clock.wasm`. Build the current packaged image as `ksip:lab`. From the repository root on a Linux Docker host run `sh lab/csharp/run.sh`, then `docker compose -p ksip-csharp-lab -f lab/csharp/compose.yml down --volumes`.

The first check starts the packaged server with strict profile, no network and the clock-importing component; it requires a nonzero exit identifying component compilation failure. The isolated internal-network lab uses the explicit `csharp-clock` profile, at most two workers and no proxy or staged edits. It verifies native health, three SIPp OPTIONS calls (200), three unknown-method calls (405), a test-only trap (500) and subsequent OPTIONS recovery. Logs and reports are written under ignored `artifacts/csharp-lab/`. It does not establish production readiness or general WASI access. The package test is independent of native mock tests and direct host conformance.

## Stateful C# proxy gate

Build the server image and the real C# routing component separately, then from
the repository root on a Linux Docker host run:

```sh
export KSIP_CSHARP_SERVER_IMAGE=ksip:lab
export KSIP_CSHARP_PROXY_COMPONENT="$(pwd)/artifacts/csharp-proxy.wasm"
sh lab/csharp/proxy-run.sh
```

The component must route users 100, 101 and 102 to `asterisk-a.invalid`, 110
to `serial.invalid`, and 111 to `parallel.invalid`. The server must support
the `csharp-proxy` profile. Both configurations set two workers, queue capacity
8 and no staged header edits. The script builds only the existing SIPp/capture
and controlled-peer fixture images, not the server or SDK. It mounts the
supplied component read-only and uses the supplied image for KSIP.

The first two isolated runs reuse the Asterisk SIPp answer, busy, CANCEL and
PCMU echo checks, and capture signaling at both PBXs. Each maps the same guest
target to a different native upstream. The first also sends an INVITE from
an untrusted source and an unknown target from the trusted source. The first
must be silently dropped and the second must receive 403. Captures must show
both requests arriving at KSIP and neither at either PBX. The third
uses Asterisk's serial 503-to-answer scenario. The fourth reuses the controlled
peer suite for serial denial/retry, parallel sibling cancellation, crossed
2xx and negative aggregation. Run these fixed-subnet suites sequentially and
do not run them concurrently with the original Asterisk or fork labs. They use
synthetic data and expose no host ports. Reports, captures and logs are under
ignored `artifacts/csharp-proxy/{a,b,group,fork}/`; each project is torn down
on exit. These are acceptance checks only when actually run successfully; they
do not establish general authentication, unauthorized target policy, production
readiness or coverage beyond the scenarios described.
