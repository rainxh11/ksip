# Access Via topology wire gate

This isolated gate enables `access.hide_via_topology` with no push or parking profile. It uses synthetic credentials and loopback peers. The proxy retains the native top Via and restores bounded hidden hops only for correlated responses from the pinned endpoint. This does not hide Record-Route, From/To, Call-ID, SDP addresses or other topology, and does not provide restart recovery or clustered state.

The following uses existing KSIP cache volumes and the existing synthetic policy component built by the access-server lab:

```sh
docker run --rm --network none -v "$PWD:/workspace" -v ksip-registry:/cache/cargo -v ksip-cluster-target:/cache/forge-target -v ksip-access-server-guest:/cache/guest -w /workspace -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 ksip-dev:0.2.2 sh -ec 'forge build --offline --locked -p ksip --features browser-edge; cp /cache/forge-target/debug/ksip /tmp/ksip-topology; python3 scripts/topology_wire.py /tmp/ksip-topology /cache/guest/access-server-policy.wasm'
```

It covers both INVITE directions, response restoration, hold and UPDATE, CANCEL, Digest challenge and retry, ACK and BYE, malformed response Via rejection, and existing authorization checks. It verifies SIP signaling only; it is not RTP, browser, Asterisk, push or failover acceptance.
