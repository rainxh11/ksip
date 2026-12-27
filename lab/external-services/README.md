# External component conformance

Run from the checkout in PowerShell with the repository's pinned Linux images.
The cache and registry must contain the locked dependencies. For a cold cache
omit `--offline` during preparation only, before joining the isolated lab.
Use an independent, disposable target when other Forge jobs are running.
Choose a unique Compose project and check for subnet overlap first.

```powershell
$project = 'ksip-wasi-conformance'
$compose = @('-p',$project,'-f','lab/external-services/infra/compose.yml')
$mount = @('--rm','-v',"${PWD}:/workspace",'-v','ksip-cache:/cache','-v','ksip-registry:/cache/cargo','-v','ksip-wasi-target:/cache/forge-target','-e','CARGO_BUILD_JOBS=4')
docker run @mount --network none ksip-rust-sdk:0.1.0 sh lab/external-services/build-guest.sh
docker run @mount --network none ksip-rust-sdk:0.1.0 sh lab/external-services/build-guest.sh database
docker run @mount --network none ksip-dev:0.2.2 forge build --locked --offline -p ksip --bin ksip
try {
  docker compose @compose up -d --wait
  if ($LASTEXITCODE) { throw 'lab unavailable' }
  $lab = @('--network',"${project}_external-io",'--ip','172.29.77.31','-v',"${project}_client-secrets:/run/ksip:ro")
  docker run @mount @lab ksip-dev:0.2.2 sh lab/external-services/conformance.sh database
  if ($LASTEXITCODE) { throw 'component conformance failed' }
  docker run --rm --network "${project}_external-io" --ip 172.29.77.30 ksip-dev:0.2.2 bash -ec 'for ip in 10 13; do curl -sSf "http://172.29.77.$ip:9090/counts"; echo; done'
} finally {
  docker compose @compose down -v
}
```

Remove the isolated target after the last dependent SIP or conformance check.
The runner computes the test digest inside Docker. In deployment, independently
approve every digest before staging it. Copying an arbitrary guest and deriving
its grant automatically would bypass the deployment trust boundary.

## Direct network qualification

The existing strict profile still refuses these imports. The external linker
accepts WASI 0.2.12 interfaces only. The trusted standalone proxy checks
the peer, domain, transaction revision, generation and relay target. Its
external lane runs on two Tokio threads with bounded immediate admission,
one Store per invocation, 32 MiB of guest memory, 48 host resources and four
connection attempts per invocation. A native timeout or CANCEL cancels stale
work. Send SIGUSR1 to revoke the deployment until restart. New operations and
pending outcomes then fail closed. An eligible pre-attempt guest trap may use
the existing signed fallback policy. A connect or HTTP attempt disables this
replay even after a trap. A canceled remote write can still have committed.

Use explicit private IPv4 pins only. The resolver implements an immutable
name table with no OS DNS query. It does not prove a peer's application identity.
HTTP permits exact GET paths and authority, dials the numeric pin directly,
uses the configured CA and original hostname for HTTPS, never follows redirects,
and discards response headers. Plain HTTP needs the explicit lab flag. TCP
provides create, connect, poll, bounded streams and shutdown. Bind, listen,
accept, UDP and other socket methods are absent. Grant TCP only when opaque
traffic is acceptable and enforce remote ACLs. No access to host environment
or preopened directories. The optional database fixture alone receives two
guest-readable synthetic credentials via a constructed WASI environment and
bounded random bytes. Only files explicitly named under /run/ksip ending
in -guest are eligible. A granted guest can exfiltrate those credentials to
any granted destination. Never grant a managed credential this way.

The database probe uses postgres-protocol 0.6.13 for SCRAM-SHA-256 and a
binary int4 parameter yielding 42, plus Redis RESP with AUTH, expiring SET,
GET and a rejected foreign key. Its explicit 500 million fuel cap accommodates
guest SCRAM work. The wall deadline remains 450 ms. The simple probe defaults
to 10 million fuel. This qualifies these fixtures, without a general driver
compatibility claim. Inspect independent counters on a fresh run. The N1
database run observed 11 HTTP requests, two slow requests within those 11,
one echo connection and zero requests at the denied sink. It also checked
TLS success and hostname failure, redirect, dropped and oversized replies,
403 policy denial, denied raw endpoints and name, pre/post-access traps,
concurrent fast work, cancellation, shorter native deadline and Store release.

## Managed service qualification

Replace both occurrences of the `database` argument with `managed` and start
with fresh lab volumes. Use the same images and isolation. The test component
imports `ksip:services/managed@0.1.0`. The host reads private credential files,
selects an exact HTTP path, SQL statement or Redis command, and binds arguments.
It gives the guest a typed result and random operation ID. Raw TCP has only
the echo grant. The direct HTTP comparison receives no service credential.

The managed fixture checks authenticated GET, status and redirect handling,
an idempotency key for a reservation, PostgreSQL exact decimal and NULL,
row and time limits, Redis TTL, concurrency and namespace restrictions.
One committed SQL insert survives a guest trap and a separate count observes
one row. A fresh run recorded 20 HTTP requests, 15 connections, one reservation
effect and zero requests at the denied target. Two held HTTP connections
triggered the bounded acquisition failure while two Redis increments succeeded.
The next HTTP lookup succeeded and all pool permits returned.

Connections belong to one deployment registry. Each service has independent
slots and a queue capped at twice its slot count, with a 40 ms acquisition
limit. Cancellation discards checked-out connections. PostgreSQL accepts
at most 16 parameters, 16 columns, 32 rows and 128 KiB of wire input per
operation. No open transaction, connection or cursor escapes to the guest.
Use a dedicated least-privilege database role and a separate Redis ACL
namespace. Verify read-only statements when approving the deployment.
Only synthetic plaintext services are used here. These runs do not qualify
production database TLS, failover, cluster redirects or arbitrary drivers.

## Managed TLS and lock contention

Use the managed procedure with a fresh project. Before starting Compose add
`$compose += @('-f','lab/external-services/tls.yml')`. In the conformance
command add `-e KSIP_TLS=1` before the development image. The overlay issues
separate one-day server certificates on an offline initializer. Redis
disables its plaintext listener. The PostgreSQL client negotiates SSL before
authentication and checks the backend's own SSL flag. A separate wrong-name
Redis grant must fail. The lock probe observes a held PostgreSQL advisory
lock in pg_locks, times out a competing query and verifies a fresh query.
The TLS variant only runs these checks. The original managed procedure
retains the plaintext fault relay on its isolated network.

## Deferred work and fault injection

The managed command also runs the ignored `external_generations` integration
test against the same disposable services. Give the runner the explicit
private address in the example. A test-only listener at 172.29.77.31 port
6380 relays authentication to the real Redis role, consumes one successful
increment reply and withholds it past the deadline. The next independent
GET must find exactly one increment. A second connection injects a MOVED
reply. The host must reject it without dialing the supplied endpoint.
The test replaces no server listener and publishes no port.

User 104 suspends a managed GET and resumes in a fresh Store. User 106
chooses a delayed GET. The native generation test pins both an active
direct wait and a deferred operation, publishes another generation, sends
a new request and resumes the old completion. It checks that a bad digest,
an unsupported import, a different credential registry and too many retained
versions do not replace the active generation. This exercises the real
generation manager with prepared artifacts. The signing and signal delivery
path has separate tests.

The remaining fault probes check a CPU loop, memory growth, excessive
handles, a TCP write before a trap and Redis expiry. The synthetic HTTP
provider closes the connection after committing the reserved test key
`commit-drop`. The guest requests status through the separately granted
lookup path. The host must report an uncertain outcome and never retry
the POST. The counters should show two distinct effects and two writes
including the earlier normal reservation, with zero denied-target effects.

See the [operator guide](../../docs/external-services.md) for deployment,
revocation, error handling, rotation and recovery. The [SIP lab](sip/README.md)
checks actual Asterisk behavior independently from the runtime probes.
The [acceptance record](ACCEPTANCE.md) maps checks and unsupported cases.
