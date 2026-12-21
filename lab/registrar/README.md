# Provisional registrar lab

This lab is not yet an acceptance result: the native network, Digest, query and
wildcard operations are still being integrated. It uses a private network with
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

Once the missing integration exists, from the repository root on a Linux Docker
host:

```sh
docker build -t ksip:lab .
sh lab/registrar/run.sh
```

The harness expects challenge and SHA-256 qop=auth registration, exact
retransmission, a new-transaction nonce replay rejection, bad password and
identity mismatch rejection, source-mismatched Contact rejection, stale CSeq,
query, contact expiry, nonce expiry and wildcard unregister for both users.
A separate future live-call/SIPp suite must verify lookup and call teardown;
these registration tests alone do not establish calling or TLS support.
