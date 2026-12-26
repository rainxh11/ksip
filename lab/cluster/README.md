# Two-process cluster lab

The `cluster_process` integration test starts two independent test processes
inside one Linux container. They use the real `ksip::cluster::Cluster` APIs,
exchange bounded, MAC-authenticated synthetic registration snapshots and events
over loopback TCP, and are controlled by the parent test process. The second node
can only treat a remote registration as a candidate: it asks the owning process
to recheck the epoch, revision and synthetic live-flow state before accepting it.

The test covers duplicate and tampered messages, a refused loopback connection,
a simulated dropped event, out-of-order delivery, reconciliation at a verified stream
watermark, removal tombstones without stale-event resurrection, a real
owner-process restart, and rejection of the old epoch. It does not transfer a
live socket or exercise SIP traffic.

Run from the repository root in an isolated Linux Docker environment:

```sh
docker run --rm --network none \
  -v "$PWD:/workspace" -v ksip-registry:/cache/cargo \
  -v ksip-cluster-target:/cache/forge-target -w /workspace \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 \
  -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 \
  forge test --offline --locked -p ksip --test cluster_process -- --test-threads=1
```

The pinned development image and its populated Cargo cache must already exist.

The test uses public fixed lab keys and a loopback-only operator control socket.
Its sender keys are available to the other test process for verification, so
the fixture authenticates lab messages against accidental or external tampering,
not against a malicious cluster member. The parent explicitly grants epochs;
this models a trusted authority but supplies no consensus, durable fencing,
broker, transactional outbox, production peer identity, or persistent recovery.
The one-record snapshot is taken synchronously in the owner process. Separate
production implementations and multi-host failure tests are still required.

## Durable reconciliation gate

The `durable_two_process_registrar_reconciliation_fails_closed_on_storage_loss`
case runs two independent test processes. The owner process commits synthetic
registrations through `ksip_registrar::Registrar`, projects committed revisions
and native flow references into the cluster stream, and serves a live
owner-side recheck. The replica stages updates with
`cluster::reconcile::Coordinator`; a separate storage thread writes a bounded,
versioned partition checkpoint to a synthetic private directory, syncs the
file, renames it and syncs the directory before acknowledging. A duplicate
event does not cause another write. Storage failure leaves the owner partition
unavailable until an authoritative reconciliation succeeds.

The gate also tests an unreachable/dead flow, event authentication failure,
a replica-process restart, externally granted new owner epoch, stale-epoch
rejection and a corrupted checkpoint. Loading a checkpoint after restart does
**not** authorize its recorded remote flow: the replica stays unsynchronized
until it receives a new owner snapshot, then must ask that owner to recheck the
flow before use. A pending storage timeout remains unresolved; a replacement
writer must not be started until its outcome is known or the old writer is
externally fenced.

This gate uses a lab-only filesystem adapter and fixed test keys; the generic
storage trait requires a separately implemented and reviewed atomic durable
backend. The production server does not yet wire this cluster coordinator,
registrar bridge, transport, durable fencing authority or broker. The tests do
not demonstrate cross-node SIP calls, migration of a live socket, consensus,
HA, or a multi-host failure model. A valid MAC alone does not prevent replay of
an old checkpoint: epoch authority and durable rollback fencing remain external.
