# Isolated signed recovery lab

The runner uses an internal `172.29.88.0/24` network with KSIP at `.10:5060`,
a real SIPp UAS at `.11:5060`, the trusted test client at `.20:5061`, and a
separate untrusted source at `.21:5061`. No host port is published. A signer
with no network and no Docker socket generates an ephemeral Ed25519 key in a
private volume. KSIP receives only the public key and signed artifacts through
a separate read-only volume. The key is never copied into the repository,
server or evidence directory. Volumes are removed at shutdown.

Build `ksip:lab`, `artifacts/proxy.wasm`, `artifacts/failure.wasm` and
`artifacts/phase5-deny.wasm`, then run `sh lab/recovery/run.sh` from the
repository root on a Linux Docker host. The test activates a signed trapping
candidate without fallback approval and expects 500; a signed deliberate 403
with approval remains denied; and a trapping candidate with the bootstrap hash
approved relays one call through the bootstrap component. It activates a new
generation after the upstream effect, retransmits the original request and
completes ACK/BYE. The upstream capture checks one logical INVITE branch only,
ACK/BYE and no delivery of denied or untrusted calls. Logs, synthetic traces and
PCAP are written to `artifacts/recovery/`.

This lab tests a narrowly scoped precommit trap fallback, not generic fallback,
exactly-once delivery, media recovery or production readiness. Definitions alone
do not demonstrate acceptance until an image and these artifacts pass it.
