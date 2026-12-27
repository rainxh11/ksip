[KSIP](../README.md) / [Routing API](routing-api.md) / **Built-in services**

# Query a service before routing an INVITE

To check a customer record or billing decision before forwarding an
INVITE, grant the policy access to a specific service in its host
profile. The policy requests the lookup and uses the result to decide
whether to relay the call. The profile determines who opens the
connection and which operations are available.

| I need to… | Component operation | Who talks to the backend? |
| --- | --- | --- |
| [Read MariaDB](#mariadb-through-a-named-lookup) | Suspend for `route-mariadb` | The supplied HTTP adapter runs a parameterized SELECT |
| [Read PostgreSQL](#postgresql-by-customer) | Query the statement `customers.find` | KSIP binds the arguments and uses its PostgreSQL pool |
| [Check Redis](#redis-by-extension) | Get `route_103` from `cache` | KSIP adds the prefix and enforces the command list |
| [Call a REST API](#authenticated-rest-get) | Request `billing` at `/authenticated` | KSIP supplies the bearer credential |
| [Exchange bytes over TCP](#tcp-with-a-fixed-peer) | Connect to one approved endpoint | The guest speaks the protocol over bounded WASI streams |
| [Release the guest while waiting](#waiting-without-holding-a-store) | Suspend for a managed GET | The SIP owner resumes the pinned generation |

**Choose one profile per process.** The named `[services]` profile and
the opt-in `[external]` profile are mutually exclusive. Both examples use
trusted initial INVITEs with a fixed upstream. The same extension can have
different meanings in the two labs.

The Rust examples use generated Component Model bindings. The basic
`npx ksip-routing` starters accept a method and URI and lack these imports.
For Go and C# examples of a separate service handling a KSIP lookup, see
[SQL, Redis and HTTP adapters](kamailio-comparison.md#routing-with-external-data).
Do not put connection strings or service tokens in routing code.

## MariaDB through a named lookup

For `INVITE sip:102@sip.lab.invalid`, the [Rust SDK fixture](../sdks/rust/src/lib.rs)
selects `route-mariadb`. The [host configuration](../lab/services/server.toml)
maps each name to an **HTTP adapter address**. Port 8080 here speaks HTTP.
Pointing it at the MariaDB wire port would fail.

```toml
[services]
rest = "172.29.89.30:8080"
postgres = "172.29.89.31:8080"
mariadb = "172.29.89.32:8080"
```

Put this helper inside the Rust SDK's `component` module with the
`services-lab` feature. In its request handler, return
`Ok(lookup(&metadata.method, &metadata.request_uri))` after reading
the request metadata. Keep the existing completion handler. The
existing `service_plan` checks the complete method and URI before selecting
a fixed service, user and target. Reject an unmatched request locally.

```rust
fn lookup(method: &str, uri: &str) -> ksip::routing::types::Decision {
    use ksip::routing::types::{Decision, HttpOperation, Reply, Suspension};
    let Some(plan) = super::service_plan(method, uri) else {
        return Decision::Respond(Reply { status: 403, reason: None });
    };
    Decision::Suspend(Suspension {
        operation: HttpOperation {
            service: plan.service.into(),
            method: "GET".into(),
            path: format!("/route/{}", plan.user),
            headers: vec![],
            body: vec![],
            timeout_ms: 1700,
        },
        continuation: plan.user.as_bytes().to_vec(),
    })
}
```

The [adapter](../lab/services/adapter/service.py) receives `GET /route/102`.
Both SQL adapters bind the extension as a string, preserving leading zeros.

```python
cursor.execute('SELECT decision FROM routes WHERE extension = %s', (user,))
row = cursor.fetchone()
decision = row[0] if row else 'deny'
```

The adapter validates the verdict and returns a small plaintext body.
On `io-complete`, the fixture's `service_completion` rechecks the original
URI and continuation. Only HTTP 200 with exactly `allow` proposes relay to
`sip:102@asterisk-a.invalid`. A deny returns 403. Invalid responses fail
closed. If CANCEL wins, a late allow cannot start a branch.

Try all three services with the same component and configuration.

| Named service | Allowed user | Denied user | Request sent for the allowed user |
| --- | --- | --- | --- |
| `route-mariadb` | 102 | 105 | `GET /route/102` |
| `route-postgres` | 101 | 104 | `GET /route/101` |
| `route-rest` | 100 | 103 | `GET /route/100` |

Run from the repository root with Linux Docker in a POSIX shell. The
[SDK build](../sdks/rust/README.md) creates `artifacts/services.wasm`.
In Git Bash on Windows, use `MSYS_NO_PATHCONV=1 sh lab/services/run.sh`
for the last command to preserve paths inside the containers.

```sh
export KSIP_SERVICES_IMAGE=rainxh11/ksip:0.1.0
docker pull "$KSIP_SERVICES_IMAGE"
docker build -f sdks/rust/Dockerfile -t ksip-rust-sdk:0.1.0 .
docker run --rm -v "$PWD:/workspace" -w /workspace ksip-rust-sdk:0.1.0 sh sdks/rust/build.sh
sh lab/services/run.sh
```

The [named-service lab](../lab/services/README.md) checks database outages,
read-only grants, SIP outcomes and upstream traffic. It writes the report
to `artifacts/services/results.json` and discards the databases on exit.

## Using managed services from Rust

Start with the external [component](../crates/runtime/fixtures/external-guest/src/lib.rs)
and its [managed module](../crates/runtime/fixtures/external-guest/src/managed.rs).
The helpers below belong in that module. It already generates these bindings
from [the managed WIT interface](../wit/services/services.wit) once.

```rust
wit_bindgen::generate!({ path: "../../../../wit/services", world: "client" });
use ksip::services::managed::*;
```

Use the complete [managed profile](../lab/external-services/managed.toml)
with the [proxy settings](../lab/external-services/proxy.toml). The TOML
below highlights existing grants. Do not append duplicate tables. The
[lab runner](#run-the-external-examples) substitutes the component digest
and supplies ephemeral credentials. Its plaintext setting is for an isolated
lab. Use [TLS and independently approved grants](../docs/external-services.md)
for a deployment.

A successful `call` returns an operation ID and a typed `data` value.
These read helpers use `Some(true)` to permit, `Some(false)` to deny and
`None` for a missing decision or dependency failure. Keep the last two
outcomes distinct when choosing the SIP response.

## PostgreSQL by customer

The operator approves a single statement in the `customers` service.
The guest supplies the statement name and a typed value for `$1`.

```toml
[external.service.kind.postgres.statements]
find = { sql = "SELECT id, routing_group, balance, NULL::text FROM customers WHERE username = $1", write = false }
```

```rust
fn primary_customer(username: &str) -> Option<bool> {
    let query = Operation::Query(Statement {
        name: "find".into(),
        parameters: vec![Scalar::Text(username.into())],
    });
    let Outcome::Rows(result) = call("customers", &query).ok()?.data else {
        return None;
    };
    match result.rows.as_slice() {
        [] => Some(false),
        [row] => match row.as_slice() {
            [Scalar::Integer(_), Scalar::Text(group),
             Scalar::DecimalText(_), Scalar::NullValue] => Some(group == "primary"),
            _ => None,
        },
        _ => None,
    }
}
```

The [seed data](../lab/external-services/infra/init.sql) puts `alice` in
`primary` and `blocked` in `denied`. A missing customer is denied. Multiple
rows or unexpected types indicate a broken contract. The balance arrives
as exact decimal text. This example only checks the routing group.

## Redis by extension

The `cache` service in the lab has this grant. A lookup-only deployment
can restrict the operation list and Redis ACL to reads.

```toml
[external.service.kind.redis]
user = "ksip_service"
prefix = "ksip:"
operations = ["get", "set", "increment", "delete"]
```

```rust
fn cached_route(extension: &str) -> Option<bool> {
    if !(1..=16).contains(&extension.len())
        || !extension.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(false);
    }
    let get = Operation::Get(format!("route_{extension}"));
    match call("cache", &get).ok()?.data {
        Outcome::Value(Some(value)) if value == b"allow" => Some(true),
        Outcome::Value(Some(value)) if value == b"deny" => Some(false),
        _ => None,
    }
}
```

For a lab setup invocation, seed a short-lived decision and read it back.
In a real policy only an authoritative source should populate this cache.

```rust
fn seed_and_read() -> Option<bool> {
    let set = Operation::Set(Entry {
        key: "route_103".into(),
        value: b"allow".to_vec(),
        ttl_ms: 10_000,
    });
    match call("cache", &set).ok()?.data {
        Outcome::Stored => cached_route("103"),
        _ => None,
    }
}
```

The actual Redis key is `ksip:route_103`. Supply only the suffix, using
1–64 ASCII letters, digits, underscores or hyphens. A full SIP URI is
invalid here. A miss returns `Outcome::Value(None)`. The helper treats
misses, malformed values and errors as unavailable. Managed Redis does
not follow cluster redirects. See the [Cluster adapters](kamailio-comparison.md#redis-cluster)
if you need a cluster-aware client.

## Authenticated REST GET

The `billing` service grants `GET /authenticated`. The host reads the
credential from `/run/ksip/http-token` and sets the Authorization header.
The guest supplies only the allowed path.

```rust
fn billing_allows() -> Option<bool> {
    let get = Operation::Http(HttpRequest {
        path: "/authenticated".into(),
        body: None,
        idempotency_key: None,
    });
    let Outcome::Response(response) = call("billing", &get).ok()?.data else {
        return None;
    };
    match (response.status, response.body.as_slice()) {
        (200, b"allow") => Some(true),
        (200, b"deny") => Some(false),
        _ => None,
    }
}
```

An HTTP 503 or redirect is a response, so checking only whether `call`
succeeded would permit the wrong call. For an approved POST, supply
`Some(body)` and a stable idempotency key. Reconcile an unknown outcome
with the provider before attempting another write.

## Make the SIP decision

Add this function to `managed.rs`. Keep the original extension when
changing to the approved upstream domain. The three branches are
alternative policies. A dependency failure must never become a relay.

```rust
pub(super) fn decide(method: &str, uri: &str) -> super::ksip::routing::types::Decision {
    use super::ksip::routing::types::{Decision, Reply, Target};
    let (user, verdict) = match (method, uri) {
        ("INVITE", "sip:103@lab.invalid") => ("103", primary_customer("alice")),
        ("INVITE", "sip:104@lab.invalid") => ("104", cached_route("104")),
        ("INVITE", "sip:105@lab.invalid") => ("105", billing_allows()),
        _ => return Decision::Respond(Reply { status: 403, reason: None }),
    };
    match verdict {
        Some(true) => Decision::Relay(Target {
            uri: format!("sip:{user}@upstream.invalid"),
            listener: None,
        }),
        _ => Decision::Respond(Reply {
            status: if verdict.is_some() { 403 } else { 503 },
            reason: None,
        }),
    }
}
```

In a copy of the external guest built with the `managed` feature, replace
the body of `on_request` with these two lines.

```rust
let metadata = ctx.request_metadata()?;
Ok(managed::decide(&metadata.method, &metadata.request_uri))
```

The cache example seeded 103, so the lookup for 104 deliberately misses.
This decision function illustrates an alternative mapping. Run the
conformance suite with the original numbered scenarios. Native ingress
and relay checks apply to every proposal.

## TCP with a fixed peer

The `[external]` table pins the name and the socket separately. The
managed profile grants raw TCP only to the lab echo service.

```toml
tcp = ["172.29.77.10:9000"]
dns = [{ name = "billing.internal", address = "172.29.77.10" }]
```

This helper uses the WASI Preview 2 socket imports in the external guest.
Send a fixed four-byte probe and read exactly four bytes. TCP can split
a reply across reads. Never treat an echo as permission to route a call.

```rust
fn echo_probe() -> Option<bool> {
    use wasip2::sockets::{
        instance_network::instance_network,
        ip_name_lookup::resolve_addresses,
        network::{IpAddress, IpAddressFamily, IpSocketAddress, Ipv4SocketAddress},
        tcp_create_socket::create_tcp_socket,
    };
    let net = instance_network();
    let names = resolve_addresses(&net, "billing.internal").ok()?;
    let IpAddress::Ipv4(address) = names.resolve_next_address().ok()?? else {
        return None;
    };
    let socket = create_tcp_socket(IpAddressFamily::Ipv4).ok()?;
    let peer = IpSocketAddress::Ipv4(Ipv4SocketAddress { address, port: 9000 });
    socket.start_connect(&net, peer).ok()?;
    socket.subscribe().block();
    let (input, output) = socket.finish_connect().ok()?;
    output.blocking_write_and_flush(b"PING").ok()?;
    let mut reply = Vec::new();
    while reply.len() < 4 {
        let chunk = input.blocking_read((4 - reply.len()) as u64).ok()?;
        if chunk.is_empty() {
            return None;
        }
        reply.extend(chunk);
    }
    Some(reply == b"PING")
}
```

The guest owns framing, protocol validation and any application encryption.
For a real protocol handle readiness and retryable errors within the native
deadline. Keep managed endpoints separate from raw TCP grants.

## Waiting without holding a Store

A managed `call` occupies a guest Store while waiting. The external lab
allows eight Stores, four attempts per invocation and a 450 ms invocation
budget. For a slower GET, see the [suspend and resume implementation](../crates/runtime/fixtures/external-guest/src/lib.rs)
for user 104. It requests `billing` at `/authenticated` with continuation
`[1, 104]`. A fresh invocation receives `Event::IoComplete` under the pinned
generation. This path accepts one managed GET before any other attempt.
It cannot defer SQL or Redis, or suspend again on completion.

## Run the external examples

Follow the [PowerShell conformance procedure](../lab/external-services/README.md)
from the repository root. Use `managed` in place of `database` for both
`build-guest.sh` and `conformance.sh`. The resulting component runs in
Wasmtime against real synthetic services on a private Docker network.

| Shipped fixture | What to check |
| --- | --- |
| 103 | Authenticated GET, Redis increment and PostgreSQL customer row |
| 110 | TCP echo with multiple reads |
| 130 | Redis SET, GET, DELETE and a miss |
| 131 | Unapproved key, service, statement and HTTP path rejected |
| 132 | A SQL metacharacter in a bound argument returns no rows |
| 137 | 503 and 302 preserved for the policy to handle |

For a SIPp call through Asterisk, keep the built target volume and run
the [SIP lab](../lab/external-services/sip/README.md) before removing it.

```powershell
./lab/external-services/sip/run.ps1 -Managed
./lab/external-services/sip/run.ps1 -Continuation
```
