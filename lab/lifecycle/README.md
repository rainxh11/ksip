# Signed live lifecycle lab

Build `ksip:lab`, `artifacts/proxy.wasm` and `artifacts/phase5-deny.wasm`.
On a Linux Docker host run `sh lab/lifecycle/run.sh` from the repository root.
The project uses an internal 172.29.87.0/24 network; no ports are published.
The initial proxy guest relays the synthetic INVITE to a real SIPp UAS. A
separate signer creates an ephemeral Ed25519 key in its private Docker volume;
only a raw public key, signed manifests and WASM artifacts are mounted
read-only into the server. Private key material is never mounted to KSIP or
written to the repository or test artifacts. The host shell alone runs
`docker compose kill -s HUP`; no container receives the Docker socket.

The runner activates signed generation 2 during the answered call and verifies
a fresh INVITE is denied with 403 while a retransmission of the original retains
its 200 and the original dialog completes ACK/BYE. It then checks an unsigned
candidate and a validly signed stale candidate are rejected without changing
the active denial policy. Signed generation 3 rolls back to the prior proxy
policy, establishes and tears down another call, and waits for generation 1 to
retire after transaction retention. A packet capture verifies exactly two
upstream Call-IDs, each with one logical Via branch, and no denied call relayed.
Native UDP health remains available before and after activation while generic
stateless application routing is disabled in this fixed-proxy reload profile.

`artifacts/lifecycle/` contains only synthetic traffic, summaries and logs;
the Compose project and both volumes are removed on exit. A passing run is
required evidence; definitions alone do not prove activation, draining,
fallback, crash recovery, media continuity or production readiness. Fallback
is disabled in this slice. The short-lived signer key is deliberately not a
production key-management example. Concurrent HUP staging requires a separate
deterministic loader/barrier test; this lab does not claim it from signal timing.
