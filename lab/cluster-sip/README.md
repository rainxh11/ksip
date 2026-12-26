# Two KSIP registrars on one Linux host

## UDP process gate

Use a populated Linux Docker build cache and the validated `location.wasm`
from [the received UDP lab](../registrar-nat/README.md). The harness uses
strict UDP registration. The same guest handles both profiles.

```sh
docker run --rm --network none -v "$PWD:/workspace:ro" -w /workspace \
  -v ksip-registry:/cache/cargo -v ksip-gate-482fdcf:/cache/forge-target \
  -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  ksip-dev:0.2.2 forge build --offline --locked -p ksip --features browser-edge
docker run --rm --network none --user 10001:10001 \
  -v "$PWD:/src:ro" -v ksip-gate-482fdcf:/target:ro \
  -e KSIP_BIN=/target/debug/ksip -e KSIP_TEST_COMPONENT=/src/artifacts/location.wasm \
  -e NO_COLOR=1 -w /src ksip-dev:0.2.2 python3 -Bu lab/cluster-sip/live.py
```

The single-server control challenges two synthetic users, requires a 404
before the destination registers, completes INVITE/180/200/ACK/BYE/200
through the real listener, then deletes the contact and verifies denial.
The two-server negative control registers one user on each independent
listener and verifies that a remote call cannot reach the second endpoint.
Each process has its own temporary credentials. No packets, passwords or
registrations persist. Passing these controls alone earns no cluster credit.

## Mixed-version restart and rollback gate

Provide two distinct Linux KSIP executables and the compatible location
component. Mount each binary and the component read-only into the same isolated
KSIP container, for example:

```sh
docker run --rm --network none --user 10001:10001 \
  -v "$PWD:/src:ro" -v /absolute/path/to/old/ksip:/versions/old:ro \
  -v /absolute/path/to/new/ksip:/versions/new:ro \
  -e KSIP_OLD_BIN=/versions/old -e KSIP_BIN=/versions/new \
  -e KSIP_TEST_COMPONENT=/src/artifacts/location.wasm -e NO_COLOR=1 \
  -w /src ksip-dev:0.2.2 python3 -Bu lab/cluster-sip/upgrade.py
```

The gate rejects identical executable content and uses private temporary test
directories with synthetic accounts. It runs old/old, old/new, new/old,
new/new and old/old rollback, with owner listed first. Each transition carries
the actual replica checkpoint into a fresh epoch, denies the old contact before
a new REGISTER, and checks a two-hop call and CANCEL. Each owner is killed and
stale routing must be denied; the next pairing checks recovery. A separate
private checkpoint copy with an unsupported future format must revoke remote
authority without modifying its bytes. The replica still serves its own
registrations. A new registration on the owner cannot reopen the failed
partition.

Both processes restart at each transition because the configured peer PIDs are
pinned. This incurs an outage and does not test a rolling, zero-downtime
upgrade or survival of active transactions or sockets. Success applies only to
the exact binary and component versions supplied, not all version pairs.

The remaining scenarios launch real owner and replica servers with separate
HA1 files and listener addresses. The supervisor starts both behind a pipe
barrier, records the exact process IDs and supplies reciprocal peer settings.
It starts the owner first, then the replica. See `paired` in [live.py](live.py)
for the complete generated TOML. Use only private directories owned by the
service UID. Their sockets are specific to a single boot.

The gate checks the committed snapshot after REGISTER, refresh, deletion,
natural expiry and return. It kills the owner, checks that local registration
still works, then restarts both processes under new epochs with the old
checkpoint and client sockets intact. Only a fresh REGISTER restores calls.
The signaling tests check both Via hops, Max-Forwards, both Record-Route
values, ACK/BYE, CANCEL/487 and registration removal before the caller's ACK.

## Deferring a remote call

The replica can set `registration_wait_ms` under `[registrar.cluster]`.
The default 0 preserves immediate denial. Values from 1000 to 10000 allow
the native transaction to wait for the logical location approved by WASM.
An explicit, durable empty record on a live peer is required. An expired
positive record, missing peer, stale checkpoint or ambiguous destination
cannot authorize a wait. This profile issues no push notifications.

The packet loop retains up to 64 waits, at most eight per address. An
eligible new contact must have a newer revision in the same owner epoch.
The caller must still hold its original registration revision and endpoint.
The owner checks the destination again before sending. Terminal and cancelled
waits cannot resume. The lab checks a retransmitted INVITE, late branch,
CANCEL, expiry, caller re-registration, quota reuse and loss of the owner.

## Snapshot and delivery channels

Only the strict volatile authenticated UDP registrar profile supports this
opt-in hop. The replica requires a single eligible remote candidate and
pins its revision and flow across the WASM policy call. The SIP owner checks
the projection, current native revision, contact, expiry and observed peer
before sending to the callee. A separate verified channel carries requests
to the owner. Its queue holds up to 16 packets with a one-second limit.
SIP responses return through the configured UDP hop. Native transactions
handle correlated follow-ups against the original grant. A rejected IPC
delivery never authorizes a direct datagram to the Contact.

The transport is a Unix-domain socket in an operator-created private directory.
The supervisor must provide exact peer PID, UID, node ID and externally fenced
epoch, and an explicit bounded allowlist of tenant/AoR scopes; same-UID processes and the supervisor are trusted. PID reuse and old
checkpoints require a fresh externally authorized epoch. No distributed fence,
consensus, remote transport security or cross-host support is supplied. A
bounded one-slot worker isolates the host owner loop from socket and disk I/O.
A disconnected, idle or overloaded channel invalidates the replica partition.
Persisted checkpoint bytes never automatically authorize contacts after restart;
a live, peer-verified authoritative snapshot is mandatory. The file store uses
an exclusive lock, descriptor-relative no-follow files, atomic rename and fsync.
An ambiguous write or leftover staging file fails closed and requires operator
reconciliation; it is not automatically replayed.

The peer must send an authoritative snapshot at least once every three seconds;
more than five frames per second is rejected. The first live snapshot and
every change require durable acknowledgement. An identical heartbeat on
that same connection keeps the committed view readable without rewriting it.
The host must call `Replica::poll` regularly. Disconnect,
idleness, malformed input, queue overflow and storage uncertainty fail the
partition closed on detection. Peer loss detection is bounded by the socket
timeout plus the host's polling interval, not instantaneous. A checkpoint from a
previous epoch may be inspected but cannot authorize a contact; a checkpoint
from a newer epoch prevents startup. At the same epoch, a live snapshot below
the durable watermark or conflicting at that watermark is rejected. The
checkpoint is access-controlled by the private directory and is not encrypted or
protected against a malicious same-UID supervisor. Rollback of the storage
itself still requires an independent trusted fence.

The focused offline Linux Docker check, using the existing populated KSIP cache
volumes, is:

```sh
docker run --rm --network none -v "$PWD:/workspace" \
  -v ksip-registry:/cache/cargo -v ksip-cluster-target:/cache/forge-target \
  -w /workspace -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 \
  -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 sh -c '
    find crates wit -type f -exec touch {} + &&
    forge test --offline --locked -p ksip --test cluster_host_process -- --test-threads=1 &&
    forge test --offline --locked -p ksip --lib cluster::host::tests'
```

The focused host tests use synthetic Registrar state and separate OS processes.
They check peer PID/UID, bad frames, bounded staging,
source process loss, epoch restart, untrusted old checkpoints, rollback and
conflicting snapshots, storage failures and unsafe file paths. Neither suite
establishes independent-host failover, distributed fencing, socket migration,
or continuation of a live transaction after loss of its process.
