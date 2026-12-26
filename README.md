# KSIP

KSIP is an independent Rust SIP proxy project. The native server owns SIP
protocol state. Routing policies compile to WebAssembly components using the
[shared WIT contract](wit/router.wit). There is no KEMI, routing language,
or native plugin loader.

With no configuration the server answers only local health requests to
`sip:health@localhost`. The routing lab invokes an actual compiled policy at
`sip:route@sip.lab.invalid` using bounded workers and fresh Wasmtime stores.
It permits local replies and no external forwarding. See
[current evidence](STATUS.md) before using the
[architecture and roadmap](ksip-plan/README.md) as a feature list.

See the [release runner](deploy/lab/README.md) for Asterisk, RTPengine,
deferred calls, clustering, Kamailio comparison and packet faults.
Run the REST/database and timing profiles separately. Review the
[security boundaries](docs/security-boundaries.md) and
[release inventory](docs/release-inventory.md) before deployment.

## Generate a routing project

Build the local npm package from the repository root with Linux/amd64
Docker and BuildKit. Use Node.js 20+ to run the bundled Rust generator.

```sh
docker build --target dev -t ksip-dev:0.2.2 .
docker build -f tools/ksip-routing/Dockerfile --output type=local,dest=artifacts/ksip-routing .
npx --yes --package=./artifacts/ksip-routing/ksip-routing-0.1.0.tgz ksip-routing --sdk csharp my-router
cd my-router
docker build --output type=local,dest=out .
```

Choose `csharp`, `rust`, `go`, `typescript` or `dart`. Each project contains
the SDK source, WIT, tests and an editable policy. Its build exports
`out/policy.wasm`. The starter only proposes a relay for one synthetic
INVITE. Configure trusted ingress and an authorized destination in KSIP
before forwarding real traffic. C# needs the restricted C# proxy profile.
TypeScript and Dart embed QuickJS inside the guest and support synchronous
request decisions. See the [CLI guide](tools/ksip-routing/README.md) and
[component checks](docs/routing-starters.md).

## Run the isolated SIPp lab

Use Linux x86-64 containers with Docker Compose and BuildKit. Run from the
repository root. The lab publishes no SIP ports. It uses only synthetic
messages and exits nonzero if a check fails.

```sh
docker compose -f lab/sipp/compose.yml up --build --abort-on-container-exit --exit-code-from sipp
docker compose -f lab/sipp/compose.yml down --volumes
```

Console output uses UTC timestamps with microseconds and ANSI colors by
default. Set `KSIP_LOG_COLOR=auto` for TTY detection or `never` for plain
text. A nonempty `NO_COLOR` overrides color selection. Set
`CONSOLE_LOG_SHOW_EXTRA_FIELDS=true` to show optional diagnostic fields.

## Build and test

The multistage build installs [0xtlt Forge](https://github.com/0xtlt/forge)
v0.2.2 with an archive checksum. The final image runs a musl binary as
UID 10001 on Alpine. No local Rust installation is needed.

```sh
docker build --target dev -t ksip-dev:0.2.2 .
docker run --rm -v "$PWD:/workspace" -v ksip-cache:/cache ksip-dev:0.2.2 sh -ec '
  forge fmt --all -- --check
  forge clippy --locked --workspace --all-targets -- -D warnings
  forge test --locked --workspace'
docker build -t ksip:local .
```

## Compare two compiled routing policies

Build the dev image above first. The following commands generate test
components under `artifacts/`. These fixtures deliberately trap on the
synthetic method `TRAP`. Keep them out of live deployments.

```sh
docker build -f sdks/rust/Dockerfile -t ksip-rust-sdk:0.1.0 .
docker run --rm -v "$PWD:/workspace" -v ksip-cache:/cache ksip-rust-sdk:0.1.0 sh sdks/rust/build.sh
docker build -f sdks/go/Dockerfile -t ksip-go-sdk:0.1 .
docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1
docker run --rm -v "$PWD:/workspace" -v ksip-cache:/cache ksip-dev:0.2.2 \
  forge run --locked -p ksip-runtime --bin conformance -- artifacts/rust.wasm artifacts/go.wasm
```

The runner rejects duplicate binaries and checks OPTIONS, an unknown method,
an actual runtime trap, a successful new invocation after the trap, and a
typed initialization error for each guest. The linker grants no WASI access.
See the [Rust](sdks/rust/README.md), [Go](sdks/go/README.md),
[C#](sdks/csharp/README.md), [TypeScript](sdks/typescript/README.md) and
[Dart](sdks/dart/README.md) SDK guides for their Docker checks and limitations.

For integrated scenarios, see the [two-registrar lab](lab/cluster-sip/README.md),
[forked calls with RTPengine](lab/media-fork/README.md),
[delayed offers answered in ACK](lab/media-late/README.md),
[access route privacy checks](lab/topology/README.md) and
[rolling upgrade and rollback lab](lab/maintenance/README.md).

## Exercise routing over UDP

After building the two test components above, run the
[routing lab](lab/routing/README.md). Both containers use the same Alpine
binary and [TOML settings](config/README.md) with different mounted components.

```sh
docker build -t ksip:lab .
docker compose -f lab/routing/compose.yml up --build --abort-on-container-exit --exit-code-from probe
docker compose -f lab/routing/compose.yml down --volumes
```

The probes exercise SIPp traffic, header reads, scoped edits, authorization
denials, malformed replies, traps, loop interruption and recovery. JUnit,
JSON and synthetic traces are written under `artifacts/routing/`. The default
SDK builds also produce rust-production.wasm and go-production.wasm without
the test methods. Those names distinguish the fixtures and do not certify
production readiness. The [C# SDK](sdks/csharp/README.md) is experimental.

## Run the stateful proxy labs

The Rust SDK build also produces `artifacts/proxy.wasm`. The guest chooses a
destination for each initial INVITE. The native proxy checks the ingress
socket and destination, assigns a branch, and handles retransmissions, ACK,
CANCEL and BYE. These fixtures trust one exact SIPp address on a private
network. This is a lab access rule and provides no caller authentication.

After the image and guest builds above, run the lab scripts from the
repository root on a Linux Docker host.

```sh
sh lab/asterisk/run.sh
sh lab/asterisk/run-group.sh
sh lab/refresh/run.sh
sh lab/faults/run.sh
sh lab/faults/fork-run.sh
```

The [Asterisk lab](lab/asterisk/README.md) directs SIPp to each PBX in
separate runs. It captures both sides and checks a direct PCMU echo. Media
travels between the simulated endpoint and Asterisk. The
[fault lab](lab/faults/README.md) uses a controlled SIPp responder to check
retransmissions, cancellation ordering and a silent upstream. The two labs
reserve private subnets `172.29.83.0/24` and `172.29.84.0/24` respectively.

The group run uses both PBXs for a single call. Asterisk A returns 503
before KSIP tries B. The fork suite uses controlled UDP peers to produce
simultaneous answers, failed branches and cancellation races. See the
[two-target decision](docs/adr/proxy-groups.md) for the exact retry rules.
The [refresh lab](lab/refresh/README.md) checks a mid-call SDP re-INVITE,
its second ACK and BYE on the same Asterisk target.

## Relay PCMU through RTPengine

With `ksip:lab` and the Rust proxy guest built, run `sh lab/media/run.sh`.
The [media lab](lab/media/README.md) uses SIPp, Asterisk and userspace
RTPengine on an internal network. The host checks the offered SDP, sends a
bounded NG request and validates the rewritten address and port before
forwarding. Captures verify media in both directions and cleanup after
BYE, rejection and CANCEL. See the [media restrictions](docs/adr/rtpengine.md)
for handling an uncertain answer or delete.

## Make calls with the React and SIP.js phone

Build the Rust guests first to produce `artifacts/ws.wasm`. Then run the
[browser lab](lab/browser/README.md) in Linux Docker.

```sh
docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:browser .
docker run --rm --read-only --network none --entrypoint sh -v "$PWD/scripts/check_runtime.sh:/check.sh:ro" ksip:browser /check.sh browser-edge
sh lab/browser/run.sh all
```

Chromium runs the [test phone](lab/browser/app/README.md) in separate
contexts for Alice, Bob and Carol. The suite checks calls over both WS and
WSS, remote audio levels during mute and unmute, and rejection of an
unauthorized destination. Extension 2000 answers before Asterisk dials Bob.
Extension 2001 reaches Bob first and Carol after forwarding is enabled.
The remaining cases cover DND and a recovery call, blind transfer and an
attended transfer with a consultation call and REFER with Replaces.

The optional [WebSocket edge](docs/adr/browser-websocket.md) uses Wasm
to approve initial destinations. Asterisk authenticates the phones, keeps
their registrations and handles WebRTC media. This lab uses a fixed PBX
and synthetic credentials on an isolated network. The RTPengine lab
exercises a separate UDP call path.

## Replace a routing component during a call

Run `sh lab/lifecycle/run.sh` with the current image and Rust guest builds.
The [lifecycle lab](lab/lifecycle/README.md) uses a separate signer and sends
SIGHUP to stage a candidate. The active dialog must keep working while the
new policy denies a fresh call. A signed rollback restores routing. Packet
captures check that the proxy sends no additional logical INVITE.

Reload is opt-in for a single fixed upstream. The server keeps native health
checks active and disables the stateless application route in that profile.
Activation state is in memory. Restarting loads the operator's bootstrap
component. See [deployment limits and trust policy](docs/adr/signed-reload.md).

Run `sh lab/recovery/run.sh` to check [precommit recovery](lab/recovery/README.md).
The operator must opt in and the signed candidate must approve the exact
bootstrap digest. An eligible handler trap can start one recovery attempt.
Policy denials, timeouts and failures after an upstream send cannot.

## Register two synthetic users

Run `sh lab/registrar/run.sh` after the image and Rust guest builds. The
[registrar lab](lab/registrar/README.md) creates short-lived test credentials
in a Docker volume and checks SHA-256 Digest authentication, contact lookup,
expiry and removal for Alice and Bob. It also checks that replayed nonces,
incorrect credentials and mismatched contacts fail. Each contact must match
its UDP source. The in-memory registrar loses its bindings on restart.

Run `sh lab/registrar/call-run.sh` next. The [registered call test](lab/registrar/call-README.md)
uses `artifacts/location.wasm` to request a logical destination. KSIP checks
the caller's current binding and looks up the recipient before sending an
INVITE. The test keeps a dialog open past the caller's registration expiry,
then checks BYE and rejects a new call. This lab relies on the registered
UDP endpoint on an isolated network. It does not challenge each INVITE.

Use `sh lab/registrar/call-failure-run.sh` to exercise a trapping guest.
An authenticated caller receives 100 then 500. A spoofed caller receives
403 before routing starts. The destination must see no INVITE in either case.

## Check TCP and mutual TLS

Run `sh lab/stream/run.sh` with the same server image and Rust guest build.
The [stream lab](lab/stream/README.md) creates short-lived certificates in
disposable volumes. It checks SIPp OPTIONS, fragmented and coalesced messages,
invalid lengths, idle deadlines, certificate validation and UDP recovery.
These listeners handle local health requests only. The stateful proxy lab
uses UDP. The browser profile has its own WS and WSS listeners.

## Verify the upstream against a DNS pin

The optional [DNS lab](lab/dns/README.md) runs a synthetic SRV and address
resolver, a fixed UDP proxy and SIPp. It requires the Rust proxy guest.

```sh
docker build --build-arg KSIP_FEATURES=dns-pin -t ksip:dns .
sh lab/dns/run.sh
```

With `--config PATH --dns-pin IP:PORT TARGET`, the service name comes from
`proxy.target_domain`. The private nameserver must return exactly the
approved target and configured upstream socket. An invalid answer prevents
startup. When the TTL expires, new relays receive 503 and current dialogs
can finish. This profile requires a restart for another lookup.

## Route with a named service

Run `sh lab/services/run.sh` to start the [service lab](lab/services/README.md)
with the current server and `artifacts/services.wasm`. The guest can request
one bounded lookup. The host sends HTTP to a fixed adapter, and the two SQL
adapters query live PostgreSQL and MariaDB with read-only accounts. The lab
tests calls, denial, timeout, cancellation, database outages and replay.

Run `sh lab/service-swap/run.sh` to [change the policy during a lookup](lab/service-swap/README.md).
The existing transaction must resume under its original policy and a new call
must use the replacement. The [service contract](docs/adr/named-services.md)
describes the deadlines, permissions and delivery limits.

Use `sh lab/service-swap/run.sh revoke` to revoke access across two live
generations. Read the [SIGUSR1 scope and restart behavior](docs/adr/signed-reload.md)
before operating the named-service profile.

## Test the experimental C# guest

Follow the [C# build instructions](sdks/csharp/README.md) to produce
`artifacts/csharp-clock.wasm`, then run `sh lab/csharp/run.sh`. This
[isolated test](lab/csharp/README.md) first checks rejection by the default
host. The explicit clock profile permits a monotonic clock and uses higher
execution limits. Proxy forwarding and SIP edits remain disabled in this
profile.

For stateful UDP routing, build the separate
[C# proxy component](sdks/csharp/README.md#build-the-stateful-proxy-guest)
and use `routing.profile = "csharp-proxy"`. The isolated proxy suite checks
both Asterisk targets, PCMU echo, serial failover, parallel forks and denied
calls. The guest proposes logical routes. KSIP validates each target against
the configured upstreams and handles SIP transactions.
