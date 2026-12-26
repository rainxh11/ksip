# Real access-profile control-plane lab

## REGISTER replay capacity

Run the policy build below first. For the release check, extract the
browser-edge binary from the multistage Alpine image. The script starts
the real process in an isolated Linux container and uses a synthetic
introspection service and a UDP peer that issues a Digest challenge.
No credentials need to be supplied.

```sh
docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:replay-admission .
mkdir -p artifacts/replay
cid=$(docker create --network none ksip:replay-admission)
docker cp "$cid:/usr/local/bin/ksip" artifacts/replay/ksip
docker rm "$cid"
docker run --rm --network none -v "$PWD:/workspace:ro" \
  -v ksip-access-server-guest:/guest:ro ksip-dev:0.2.2 sh -ec '
  install -m755 artifacts/replay/ksip /tmp/ksip
  python3 -Bu lab/access-server/replay_capacity_wire.py /tmp/ksip /guest/access-server-policy.wasm'
```

The wire test deliberately sets the pending transaction budget above
the replay limit. Sixteen distinct Call-IDs register on one flow for
one address of record (AoR). The next one must authenticate and receive
503 locally. An exact retransmission must replay the response without
another introspection or upstream packet. A higher CSeq on an existing
Call-ID and registration of another authorized AoR must still succeed.
If the excess request reaches the UDP peer, the peer grants it so the
test can report the client status and fail. This exposes the older
release's 502 after the upstream grant. Native tests use a controlled
clock for expiry and check that cancellation releases a staged slot.

## Crossed BYE and pre-answer UPDATE

Use the same release extraction and access component as the registration
check above. Run in Linux Docker with loopback only.

```sh
docker run --rm --network none --user 10001:10001 \
  -v "$PWD/scripts:/scripts:ro" -v "$PWD/artifacts/replay/ksip:/candidate:ro" \
  -v ksip-access-server-guest:/guest:ro ksip-dev:0.2.2 sh -ec '
  install -m755 /candidate /tmp/ksip
  timeout 90 python3 -Bu /scripts/edge_crossed_bye_wire.py /tmp/ksip /guest/access-server-policy.wasm'
```

The two peers send BYE on one established dialog before either replies.
The test varies which side sends first, which replies first and whether
the simulated handset returns 200 or 403. The PBX always replies 200.
Check both responses against the original Via, tags, Call-ID and CSeq,
then end a separate dialog on the same connection. An additional UPDATE
between 180 and 200 must carry the handset's 403 back to the PBX and
allow the INVITE to finish. These checks establish proxy behavior.
They do not certify a handset or count a denied request as a successful BYE.

## General access profile

Run from a Linux Docker-capable host at the repository root. All runtime traffic is loopback inside a `--network none` container. No published ports, real accounts, external services or pre-existing guest artifacts are used. The policy fixture is compiled specifically for `127.0.0.1:5090`, and its output is stored separately in a Docker volume.

```sh
docker run --rm --network none -v "$PWD:/work" -v ksip-registry:/cache/cargo -v ksip-access-server-guest:/cache/guest -w /work -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/guest/target -e CARGO_BUILD_JOBS=2 -e KSIP_WS_POLICY_TARGET=127.0.0.1:5090 -e KSIP_WS_POLICY_OUTPUT=/cache/guest/access-server-policy.wasm ksip-rust-sdk:0.1.0 sh lab/ws-upstream-policy/build.sh
docker run --rm --network none -v "$PWD:/work" -v ksip-registry:/cache/cargo -v ksip-access-server-target:/cache/forge-target -v ksip-access-server-guest:/cache/guest -w /work -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target/access-server -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 sh -ec 'forge build --offline --locked -p ksip --features browser-edge; python3 scripts/access_server_wire.py /cache/forge-target/access-server/debug/ksip /cache/guest/access-server-policy.wasm'
```

The script creates a private temporary configuration and credential snapshot, generates synthetic secrets, starts the real KSIP process, checks the WebSocket handshake and inactive-token denial, and exchanges REGISTER with synthetic HTTP introspection and a loopback UDP PBX. The PBX sends a SHA-256 Digest 401 and a 200 with expiry only in Contact. The client checks contact restoration and absence of generated secrets in responses and logs. After registration the fixture sends an INVITE for an explicitly allowed extension, checks forwarding to the fixed PBX, returns a synthetic 200, and verifies that the client ACK and BYE reach the PBX and the BYE 200 reaches the client. On the first established call, both WS and PBX endpoints send in-dialog hold and resume offers with synthetic SDP. The fixture checks the distinct opaque PBX and WS Contact targets, tags, CSeq values, final responses and ACK delivery before teardown. It exercises bodyless UPDATE from the trusted PBX in the tagged early dialog and again after confirmation, with untrusted-source, WS-origin, SDP-body, stale CSeq and retargeting negative checks. Exact retransmissions receive the cached response without another WS delivery; changed same-branch messages are rejected. It also rejects an ACK with the wrong branch and checks that the matching non-2xx ACK stops retransmissions after a BYE has ended the dialog. A synthetic REFER drives two rapid NOTIFY requests before client replies; the fixture retransmits the earlier request after the terminating one and checks exact-branch replay and wrong-branch denial. It then verifies that an unconfigured call target is denied and does not reach the PBX. After closing the registered flow, the script verifies that a replacement flow cannot call before registering and can register and complete the same signaling exchange afterward.

The JWT-shaped values have synthetic signatures: the loopback introspection fixture attests only the exact generated good token. This does not test JWT signature verification. The synthetic endpoints check signaling and SDP bytes only; the fixture does not claim negotiated media, RTP, WSS, browser interop, real Asterisk interoperability, transfer, process recovery or production readiness. The flow test observes external behavior and does not inspect internal registrar state directly. Tests clean up the server, sockets and temporary secrets on exit. The named Docker volumes may be retained as build caches and contain the generated component but no generated test credentials.
