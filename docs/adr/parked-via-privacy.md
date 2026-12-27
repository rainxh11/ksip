# Via privacy for parked and forked browser calls

## Decision

Allow `access.hide_via_topology = true` together with `[access.push]`.
The ordinary call path already restores hidden hops using its native
transaction owner. A parked call can outlive the original WebSocket. It
needs a mapping that survives the wait and follows its own transaction
engine, including a second eligible device.

## Boundary

- Reserve eight hop mappings per admitted engine before publishing a
  wake or committing a live fork. This covers four native transaction
  slots and up to two branches. Reap the maps with the engine. A failure
  to reserve capacity ends admission with a local 503.
- Accept no initial Route or Record-Route in this profile. Check the
  outgoing top Via against the advertised listener and keep the lower
  hops inside the owner. Never fall back to sending unmodified bytes
  after a mapping failure.
- Select the native branch and endpoint before restoring a response.
  Verify the Call-ID, tags, CSeq, method and Via through the mapper and
  transaction engine. A generated CANCEL already has only the proxy Via.
  Its response is checked against the saved CANCEL. ACK adds no mapping.
- Keep both existing Contact aliases. A resumed call advertises the
  WebSocket listener to the browser. The PBX sees the qualified SIP user
  at the UDP listener. This covers Via privacy and those aliases. SDP,
  identities and every other SIP header remain subject to their own rules.

## Checks

The parked dialog unit tests exercise both directions with privacy on
and off, including an incorrect peer and an injected Via. The
[access suite](../../benchmarks/asbc/access/README.md) exercises live and
late forks. The [integrated trial](../../benchmarks/asbc/access/directory/README.md#two-tenants-and-offline-wake)
keeps a second tenant connected through cancellation, registration and
call resumption.
