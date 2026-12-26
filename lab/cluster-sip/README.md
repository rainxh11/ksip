# Same-host cluster bridge boundary

## UDP process controls

Use a populated Linux Docker build cache and the validated `location.wasm`
from [the received UDP lab](../registrar-nat/README.md). The harness uses
strict UDP registration. The same guest handles both profiles.

```sh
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

## Snapshot bridge

This is an opt-in Linux host interface. It is not yet wired into the production
SIP listener or registrar. It cannot route a remote call, move a socket or
resume a deferred transaction. A remote contact is only a candidate; the owner
must recheck the exact epoch, registration revision, expiry and live flow before
any later use. Do not count this as a P4 SIP gate or HA.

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
more than five frames per second is rejected. Every snapshot currently goes
through durable storage, so this interface is not a throughput benchmark or a
scalable event stream. The host must call `Replica::poll` regularly; disconnect,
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

The tests use synthetic Registrar state and actual separate OS processes, not
KSIP SIP server processes. They check peer PID/UID, bad frames, bounded staging,
source process loss, epoch restart, untrusted old checkpoints, rollback and
conflicting snapshots, plus storage failures and unsafe file paths. Complete
cross-node SIP visibility, live owner recheck, deferred transaction ownership,
and process/server wiring remain unimplemented.
