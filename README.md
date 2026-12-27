<p align="center">
  <img src="assets/branding.png" height="256" alt="KSIP">
</p>

<h1 align="center">KSIP</h1>
<p align="center"><strong>A thin SIP router, stateful proxy and registrar written in Rust</strong></p>
<p align="center">
  <a href="#run-ksip">Run KSIP</a> ·
  <a href="documentations/writing-a-policy.md">Write a policy</a> ·
  <a href="documentations/routing-api.md">Routing API</a> ·
  <a href="documentations/built-in-services.md">Built-in services</a> ·
  <a href="documentations/equivalent-syntax.md">Syntax guide</a> ·
  <a href="documentations/kamailio-comparison.md">Route examples</a> ·
  <a href="documentations/module-map.md">Module map</a> ·
  <a href="benchmarks/asbc/README.md">Benchmarks</a>
</p>

I started KSIP because I got frustrated with Kamailio’s routing language.
Even for a simple rule like “try the backup PBX only if the first one
returns 503,” I had to learn special syntax, pseudo-variables and conventions
that varied from one module to the next.

I wanted a fast, lightweight alternative to Kamailio that would let me
write SIP routing logic in a language I already knew. With KSIP, you can
put that rule in a function, test it with your usual tools and compile it
to a **WebAssembly component**. The Rust host handles the SIP transaction,
including what happens if a CANCEL crosses an answer.

> **Development status** · The repository includes working components and
> isolated interoperability labs. Profiles have different capabilities.
> KSIP does not load Kamailio configuration files or native modules.
> Production readiness and full behavioral parity remain open.

## How a call moves through KSIP

```text
SIP client ── INVITE ──▶ Rust host ── request metadata ──▶ policy in Wasmtime
                         │    ▲                               │
                         │    └──── respond / relay / drop ────┘
                         │
                         └── authorized branch ──▶ PBX or registered endpoint
```

The host owns sockets, parsing, timers, registration lifetimes and dialog
routing. A policy proposes a result. The host checks the peer, destination
and current transaction before sending. TOML holds data such as listen
addresses and authorized upstreams. Asterisk can answer a call and RTPengine
can relay media. RTP packets stay outside the routing component.

## Run KSIP

Pull [`rainxh11/ksip:0.1.0` from Docker Hub](https://hub.docker.com/r/rainxh11/ksip).
The Linux/amd64 image runs as a non-root user on Alpine and includes
WebSocket support. You can try it without cloning this repository.

```sh
docker pull rainxh11/ksip:0.1.0
docker run --rm --read-only --network none -e NO_COLOR=1 rainxh11/ksip:0.1.0
```

Expect `UDP listener started` on port 5060. Stop with Ctrl+C. This isolated
start publishes no ports. With no configuration, `OPTIONS` to
`sip:health@localhost` gets a native 200 and relay stays disabled.
Logs include UTC microseconds, severity and service. Use
`KSIP_LOG_COLOR=auto` for terminal detection or `NO_COLOR=1` for plain text.

### Run with Docker Compose

Save this as `compose.yaml` in an empty directory. It exposes the SIP
listener on the host's loopback interface for local testing.

```yaml
services:
  ksip:
    image: rainxh11/ksip:0.1.0
    read_only: true
    cap_drop: [ALL]
    ports:
      - "127.0.0.1:5060:5060/udp"
```

```sh
docker compose up -d
docker compose logs ksip
# When finished
docker compose down
```

To load your own routing policy, [mount the TOML and WASM files](documentations/writing-a-policy.md#load-the-policy-locally)
and pass `--config /lab/server.toml` to the image.

### Send SIP traffic with SIPp

From the repository root, use Docker Compose v2 or later. This optional
[smoke test](lab/sipp/README.md) uses the published KSIP image and builds
only the SIPp test client. Both run on an internal network with no published
ports.

```sh
docker compose -p ksip-smoke -f lab/sipp/compose.yml build sipp
docker compose -p ksip-smoke -f lab/sipp/compose.yml up --no-build --abort-on-container-exit --exit-code-from sipp
docker compose -p ksip-smoke -f lab/sipp/compose.yml down --volumes
```

Look for **`RESULT tests=20 failures=0`** and exit
code 0 from `up`. Run `down` even after a failed check. The
[probe](lab/sipp/probe.py) checks five SIPp scenarios plus UDP assertions,
including exhausted hops, malformed packets, ACK silence and recovery.
It replaces previous smoke results under `artifacts/sipp/` with
`results.json`, `junit.xml` and synthetic traces. This checks the native
listener. To make a routed call, follow the [two-PBX walkthrough](documentations/writing-a-policy.md#make-a-call-through-two-pbxs).

## Write your first route

With Node.js 20+ and Docker, run the published
[ksip-routing generator](tools/ksip-routing/README.md)
in a trusted working directory. To build the generator from this checkout, use the
[local package instructions](documentations/writing-a-policy.md#build-the-generator-from-source).

```sh
npx ksip-routing@0.1.0 --sdk rust my-router
cd my-router
docker build --output type=local,dest=out .
```

Choose `rust`, `go`, `csharp`, `typescript` or `dart`. Each starter includes
an editable policy, tests, WIT and Docker build. The output is
`out/policy.wasm`. Building it leaves the running server unchanged.

### One route in four languages

Suppose a trusted caller dials `sip:100@sip.lab.invalid`. These are the
matching branches only. See the [complete dial plan and tests](documentations/kamailio-comparison.md)
or pick an [independent routing recipe](documentations/kamailio-comparison.md#independent-routing-recipes).

**Kamailio** · inside a request route with transaction handling configured

```cfg
if (is_method("INVITE") && $ru == "sip:100@sip.lab.invalid") {
    $ru = "sip:100@asterisk-a.invalid";
    $du = "sip:172.29.83.11:5060";
    if (!t_relay()) sl_reply_error();
    exit;
}
```

**Rust** · inside `match (method, uri)`

```rust
("INVITE", "sip:100@sip.lab.invalid") => Decision::Relay("sip:100@asterisk-a.invalid"),
```

**Go** · inside `policy.Route`

```go
if method == "INVITE" && uri == "sip:100@sip.lab.invalid" {
    return Decision{Target: "sip:100@asterisk-a.invalid"}
}
```

**C#** · inside the `(method, uri)` switch expression

```csharp
("INVITE", "sip:100@sip.lab.invalid") => new Relay("sip:100@asterisk-a.invalid"),
```

The KSIP versions return a logical URI. The [native proxy configuration](config/proxy.toml)
ties that domain to an upstream socket and restricts the caller. An exact
source address in this isolated fixture provides no subscriber authentication.

### Query a service before routing

I can keep database credentials in KSIP and let the policy ask for a
named query. For example, this Rust fragment from the managed service
profile binds the customer name to the approved PostgreSQL statement
`find`. The result contains typed rows.

```rust
let query = Operation::Query(Statement {
    name: "find".into(),
    parameters: vec![Scalar::Text("alice".into())],
});
let result = call("customers", &query);
```

The [built-in services guide](documentations/built-in-services.md) shows
how to turn the result into a SIP decision, query MariaDB through a named
adapter, read Redis, call an authenticated REST API and use a restricted
TCP connection. These examples use service-enabled components with
explicit host grants. The basic starters have no network access.

## SDK maturity

Other WASM-compatible languages can target KSIP if their toolchain produces
a component implementing the [versioned WIT world](wit/router.wit) with only
permitted imports. A browser WASM binary or a WASI command alone cannot
serve as a router. Each additional language needs host conformance tests.

| SDK | Maturity | Current scope |
| --- | --- | --- |
| [Rust](sdks/rust/README.md) | Reference implementation | Strict profile, request policies and the widest range of lab components |
| [Go / TinyGo](sdks/go/README.md) | Working lab SDK | Compiled request and proxy examples, generated bindings |
| [C# / .NET](sdks/csharp/README.md) | Experimental | Explicit restricted profiles. Use `csharp-proxy` for the generated UDP proxy |
| [TypeScript](sdks/typescript/README.md) | Pre-alpha · experimental | Synchronous request decisions via QuickJS inside the component |
| [Dart](sdks/dart/README.md) | Pre-alpha · experimental | Dart compiled to JavaScript, with the same restricted QuickJS bridge |

## Feature maturity

“Lab” means the linked scenario defines the scope. Read its prerequisites
before combining features. The [API guide](documentations/routing-api.md)
separates the WIT contract from the operations each host profile grants.

| Area | Maturity | What to try and where it stops |
| --- | --- | --- |
| SIP signaling | Lab | [UDP transactions](lab/faults/README.md), retransmits, ACK/CANCEL, [TCP and mutual TLS](lab/stream-proxy/README.md) with configured peers |
| Routing | Lab | [Two Asterisk targets](lab/asterisk/README.md), serial 503 handling, parallel branches and [health-based selection](lab/dispatch-asterisk/README.md) in separate profiles |
| Registration | Lab | [Digest, expiry and lookup](lab/registrar/README.md), [registered calls](lab/registrar/call-README.md) and [WS/WSS registration](lab/ws-registrar/README.md) |
| Browser calling | Lab | [React and SIP.js](lab/browser/README.md) over WS/WSS, mute, forwarding, DND and transfers with Asterisk |
| Media | Lab | [RTPengine](lab/media/README.md), [forks](lab/media-fork/README.md) and [late offers](lab/media-late/README.md) in bounded scenarios |
| Policy lifecycle | Restricted lab | [Signed reload and rollback](lab/lifecycle/README.md), [precommit recovery](lab/recovery/README.md) and [in-flight lookups](lab/service-swap/README.md) |
| External services | Restricted lab | [Named lookups](lab/services/README.md), [WASI HTTP, managed Redis and SQL, and deferred routing](lab/external-services/sip/README.md) |
| Distributed state | Experimental | [Two registrar processes](lab/cluster-sip/README.md) and [maintenance](lab/maintenance/README.md). No live socket migration guarantee |
| [HOMER / HEPv3](#homer-ui) | Verified in Docker | Native SIP capture, searchable call flows and [OpenTelemetry correlation in Grafana](lab/telemetry/README.md) |

### HOMER UI

Inspect one synthetic call from SIPp through KSIP to Asterisk in HOMER 11.
Follow the [one-time image and fixture setup](lab/homer/README.md#prepare-the-lab),
then run this command from the repository root in a POSIX shell.

```sh
sh lab/homer/run.sh --ui
```

1. Open [HOMER on localhost](http://127.0.0.1:18080). The script prints a
   local Docker logs command for the temporary **admin** password.
2. Search recent SIP traffic for `combined-1@lab.invalid` and open **Call Flow**.
   Both KSIP and Asterisk report their view of the same dialog.
3. Press Enter in the original terminal to remove the lab and its data.

Use synthetic traffic only. Asterisk can export unredacted SIP messages.
For your own deployment start with [capture filters, credentials and privacy](docs/observation.md).
The [load report](lab/observe-load/REPORT.md) covers overhead and overload behavior.

## Go deeper

| Goal | Guide |
| --- | --- |
| Scaffold, edit, build and load a component | [Writing a policy](documentations/writing-a-policy.md) |
| Inspect context fields, actions, errors and budgets | [Routing API](documentations/routing-api.md) |
| Look up a Kamailio expression or find where its behavior belongs | [Equivalent syntax in Rust, Go and C#](documentations/equivalent-syntax.md) |
| Compare a full dial plan, call barring, do not disturb, failover and parallel ringing | [Four-language routing examples](documentations/kamailio-comparison.md) |
| Compare SQL, Redis Cluster, hash tables, HTTP and Firebase push | [Recipe index and adapter examples](documentations/kamailio-comparison.md#example-index) |
| Query MariaDB, PostgreSQL, Redis, a REST API or a TCP peer from a policy | [Built-in services and runnable labs](documentations/built-in-services.md) |
| Decide which module responsibilities belong in the host | [Common module map](documentations/module-map.md) |
| Compare memory and throughput on UDP and registered WebSocket calls | [Run the four-router comparison](benchmarks/asbc/README.md#run-the-comparison) |
| Verify encrypted calls, mute and resume through RTPengine | [Chromium audio trial](benchmarks/asbc/media/bridge/README.md#rtpengine-as-the-browser-endpoint) |
| Test inbound calls to a registered WebSocket endpoint | [Access routing, push and fork tests](benchmarks/asbc/access/README.md) |
| Check tenant isolation through wake, reconnection and audio | [Two tenants on one trunk](benchmarks/asbc/media/bridge/README.md#two-tenants-on-one-trunk) |
| Compare HTTP request rates, WebSocket upgrades, thread counts and memory | [ntex listener results](benchmarks/asbc/access/README.md#listener-comparison) |
| Configure a mobile client and its gateway | [Push headers and upgrade notes](docs/adr/push-header-namespace.md) |
| Exercise presence, busy lamps and upstream recovery | [Desk phones](benchmarks/asbc/desk/README.md) and [two Asterisk targets](benchmarks/asbc/dispatch/README.md) |
| Explore sustained call rates and bottlenecks | [Capacity results](benchmarks/asbc/capacity/README.md) and [profiling](benchmarks/asbc/profiling/README.md) |
| Configure external I/O and verify its limits | [Service policy](docs/external-services.md) and [tested capabilities](lab/external-services/ACCEPTANCE.md) |

For development, see the [SDK conformance walkthrough](documentations/writing-a-policy.md#compare-the-repository-sdk-fixtures),
[five starter checks](docs/routing-starters.md),
[release runner](deploy/lab/README.md), [security boundaries](docs/security-boundaries.md)
and [release inventory](docs/release-inventory.md).

## License

Original KSIP code and documentation are available under the [MIT License](LICENSE).
Third-party dependencies and bundled runtimes retain their own licenses.
Keep the QuickJS notice with distributed TypeScript and Dart components.
