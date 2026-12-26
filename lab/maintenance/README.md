# Synthetic UDP maintenance drain

Build the server and proxy-lab component from the same source revision using the Forge and pinned SDK commands in `lab/cdr/README.md`, then set `MAINTENANCE_COMPONENT` to the absolute path of the validated component and run `sh lab/maintenance/run.sh` from the repository root. It reuses the existing `ksip-admit-target` volume and requires `ksip-dev:0.2.2`; the temporary lab volume and internal 172.29.97.0/24 network are removed on exit. The subnet must be free. No host port or external service is used.

The fixture first sends SIGTERM to an idle proxy and checks for clean exit. It then tests a confirmed dialog and a held INVITE during drain: readiness is 503, an existing INVITE retransmission succeeds, a new trusted INVITE gets 503, an untrusted sender gets no response, CANCEL/487/ACK and established BYE complete, and the short deadline produces a nonzero exit with an uncertainty log. Finally it repeats the active scenario with a longer deadline and waits through the native SIP retention period for a clean exit. The final case takes at least 32 seconds. It is synthetic protocol coverage, not Asterisk or production acceptance.

## Two-version rolling upgrade and rollback

Build two distinct Alpine images from clean source revisions using
`docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:rolling-old .`
and the same command with `ksip:rolling-new` on the candidate revision.
Use the Forge dev image and validated proxy component described above.
From the candidate checkout run

```sh
docker build -f lab/maintenance/Dockerfile.rolling -t ksip:rolling-test lab/maintenance
docker run --rm --network none --cap-drop ALL \
  -v "$PWD/lab/maintenance:/lab:ro" -v "$PWD/artifacts/proxy.wasm:/router.wasm:ro" \
  ksip:rolling-test
```

The harness rejects identical binaries. It starts two UDP listeners, makes
a call, drains the first listener, checks readiness and new-call rejection,
and completes a second call through the other listener before hanging up
the first. It checks each downstream peer, Record-Route, ACK and BYE.
The first upgrade deliberately supplies a malformed component. Expect a
compilation error followed by a call on the sibling and successful service
after restoring the old binary. Both listeners then upgrade one at a time
and serve fresh calls. Four sequential waits for transaction retention
make this test take a little over two minutes.

The harness selects the listener for each new call. Both versions use the
same component ABI and independent in-memory state. This gate does not
exercise automatic load balancing, schema migration, cluster reconnection,
live owner transfer, media or unexpected process failure.
