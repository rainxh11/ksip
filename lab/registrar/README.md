# UDP registrar lab

The lab exercises the native registrar using a private network with
KSIP at `172.29.85.10:5060`, Alice at `172.29.85.20:5061` and Bob at
`172.29.85.21:5061`. Each client registers an exact source-matching Contact.

A disposable, unnetworked setup container generates fresh synthetic passwords
and SHA-256 HA1 records in a Docker volume. It copies the test configuration
and changes only its nonce lifetime from 30 seconds to 3 seconds. KSIP mounts
that volume read-only and runs the production Rust component. The clients mount
the same test-only volume read-only. Credentials, authentication headers,
nonces and raw SIP packets are not written to reports. `down --volumes` removes
the generated credentials; do not reuse the volume or place real credentials
in the lab. Reports contain case names, outcomes and elapsed times only.

Build the Rust SDK components as described in the [root README](../../README.md).
Then run the following commands from the repository root on a Linux Docker host.

```sh
docker build -t ksip:lab .
sh lab/registrar/run.sh
```

Each client runs eleven checks covering readiness, SHA-256 qop=auth registration, exact
retransmission, a new-transaction nonce replay rejection, bad password and
identity mismatch rejection, source-mismatched Contact rejection, stale CSeq,
query, contact expiry, nonce expiry and wildcard unregister for both users.
A separate future live-call/SIPp suite must verify lookup and call teardown;
these registration tests alone do not establish calling or TLS support.

## Opt-in direct UDP registrar recovery

The standalone UDP registrar can persist explicitly approved, source-matching
numeric UDP contacts. It does not restore WebSocket, TCP, outbound, Path or
NAT flow proofs. The profile cannot be combined with stream or WebSocket
listeners. The private directory must already exist, be owned by the service
user and have no group or other permissions. Supply the HMAC key through a
host-managed environment variable of at least 32 bytes. Never put the key in
TOML, logs or the lab repository.

```toml
[registrar.persistence]
directory = "/var/lib/ksip/registrar"
key_ref = "env:KSIP_REGISTRAR_STATE_KEY"
expected_generation = 0
allowed = [
  { aor = "sip:alice@sip.lab.invalid", contact = "sip:alice@192.0.2.10:5061" },
]
```

`expected_generation = 0` permits startup only when no snapshot exists. For a
restart with a snapshot, set it to the exact value recorded by an independent,
trusted generation fence. Each successful snapshot advances the generation;
the server logs the committed generation without contact or key data. The
operator must arrange trusted generation recording outside the snapshot's
rollback domain. The implementation does not update an external fence and a
MAC alone cannot detect a replay of an older, valid snapshot. Never derive the
trusted fence solely from the snapshot being checked. A mismatch, missing key,
invalid MAC, unsafe directory, or clock rollback prevents startup.

State writes use one bounded worker: the owner withholds the REGISTER success
and leaves the old registrar state active until the worker syncs a staged file,
renames it and syncs the directory. An I/O failure or timeout stops the process;
the durable outcome can be unknown if failure occurs around rename or sync.
After an uncertain outcome, verify the snapshot and independent fence using an
authorized recovery procedure; do not silently reset the fence or assume the
last REGISTER failed. The snapshot is authenticated, not encrypted, and may
contain account and contact identifiers. Back up and protect it accordingly.
This single-node opt-in profile is not a distributed registrar or HA claim.

The synthetic restart and storage-failure process gate requires a previously
built Rust component. From the Linux KSIP development container, run:

```sh
KSIP_TEST_COMPONENT=/work/artifacts/rust-production.wasm \
  forge test --offline --locked -p ksip --test registrar_durable -- --ignored
```

The gate uses only loopback traffic and synthetic credentials. It checks that
an unsafe staging path produces no success and a nonzero service exit, that a
wrong boot generation is rejected, and that the exact supplied generation
restores an unexpired direct UDP registration. It does not exercise power-loss
hardware, HA, live SIP trunks or an external generation service.
