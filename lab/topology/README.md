# Access Via and route privacy wire gate

This isolated gate enables `access.hide_via_topology` with no push or parking profile. It uses synthetic credentials and loopback peers. The proxy hides lower Via hops and uses a bounded random alias for its own Record-Route; it restores route state only for the pinned endpoint and dialog tags. The profile rejects initial requests carrying preloaded Route or Record-Route headers, including single-hop headers. It does not preserve arbitrary multi-hop route sets.

The exposed proxy face remains reachable and visible. From/To, Call-ID, SDP addresses and other identifying fields are not hidden. Route mappings are process-local and do not survive restart or transfer to another node.

The concurrent-dialog check holds two answered calls on the same WebSocket
for 33 seconds so the INVITE transactions can expire. A valid route from
the other call, a repeated route and a second Route header must all fail
to reach the PBX. Both valid BYEs must still reach their respective
private targets with the proxy Route removed. The native owner reclaims an
alias once it has neither a live reservation nor a retained transaction or
dialog. The 512-slot capacity check uses a deterministic native test.

The following uses existing KSIP cache volumes and the synthetic policy component built by the access-server lab:

```sh
docker run --rm --network none -v "$PWD:/workspace" -v ksip-registry:/cache/cargo -v ksip-access-clean-61b2c64:/cache/target -v ksip-access-server-guest:/cache/guest -w /workspace -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 sh -ec 'forge build --offline --locked -p ksip --features browser-edge; cp /cache/target/debug/ksip /tmp/ksip-topology; python3 scripts/topology_wire.py /tmp/ksip-topology /cache/guest/access-server-policy.wasm'
```

It covers both INVITE directions, response restoration, forged aliases, rejected multi-hop routes, hold and UPDATE, CANCEL, Digest challenge and retry, ACK and BYE, malformed response Via rejection, and existing authorization checks. It verifies SIP signaling only; it is not RTP, browser, Asterisk, push or failover acceptance.
