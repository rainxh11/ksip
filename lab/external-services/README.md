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
  $lab = @('--network',"${project}_external-io",'-v',"${project}_client-secrets:/run/ksip:ro")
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
