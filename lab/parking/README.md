# Real-process offline parking gate

Run from a clean checkout on a Docker-capable host:

```sh
sh lab/parking/run.sh
```

By default the runner builds the current checkout's real server with `forge build --offline --locked -p ksip --features browser-edge --bin ksip` in `ksip-dev:0.2.2`. It also builds and validates the existing `lab/ws-upstream-policy` component in `ksip-rust-sdk:0.1.0`. Both builds and the test run use Docker `--network none`; Rust dependency caches and the two KSIP images must already be available. The checkout is mounted read-only, the small guest fixture is copied to the container's temporary directory, and generated artifacts go to Docker volumes. No host ports are published.

The default Forge target volume is `ksip-parking-target`; set `KSIP_PARKING_TARGET_VOLUME` to reuse another existing KSIP target. The guest cache defaults to `ksip-access-server-guest` and can be changed with `KSIP_PARKING_GUEST_VOLUME`. No prebuilt server binary is required for the default workflow.

For an explicitly identified prebuilt server and component already in Docker volumes, set all of the following. Both digests are checked before the test starts; `KSIP_PARKING_PREBUILT_VOLUME` defaults to the configured target volume.

```sh
KSIP_PARKING_PREBUILT=1 \
KSIP_PARKING_TARGET_VOLUME=ksip-admit-target \
KSIP_PARKING_PREBUILT_VOLUME=ksip-admit-target \
KSIP_PARKING_BINARY=/cache/prebuilt/parking-3da49b5/ksip \
KSIP_PARKING_SHA256=75ec71904821782bf87aa085ec38c25ffd6c310944b10f253b02fc463a9324c4 \
KSIP_PARKING_COMPONENT=/cache/guest/access-server-policy.wasm \
KSIP_PARKING_COMPONENT_SHA256=2352b9dd3421ecae381b38ade63264960f98bdeeb5e637521309f1482f5aae47 \
sh lab/parking/run.sh
```

The fixture starts a real KSIP process with synthetic credentials, a loopback introspection endpoint, a loopback UDP PBX and a signed synthetic push gateway. It checks authenticated registration and committed binding publication, offline tagged 180 and push, duplicate INVITE and REGISTER, a different authenticated device, CANCEL before and during challenged registration, expiration at the 30-second boundary with a late REGISTER, a subsequent clean call, and CANCEL ordering when a late 200 wins. A successful parked call carries 200, ACK and BYE across real WebSocket and UDP sockets. The quota cases require six sequential canceled waits to reuse their slot immediately, then admit four simultaneous waits and reject a fifth without an extra push. Gateway request signatures are checked, every PBX response is matched by Call-ID and CSeq, and each completed parked call must have exactly one wake and one cancellation event. Runtime data and synthetic credentials are confined to a private temporary directory and removed on exit.

The earlier clean `6330d2b` process run exposed a quota defect: retained completed transactions were counted as active waits, causing a fifth sequential call to receive 503. Commit `3da49b5` limits per-tenant and per-AoR counters to live waits while retaining the separate total native-state capacity. Against its clean, digest-verified browser-edge binary and the component identified above, the prebuilt override passed **13 scenarios** in an isolated container. The guest build step was also verified separately; the default combined build-and-run path was not run for that evidence.

This is synthetic signaling evidence. It does not test an actual browser, Asterisk, RTP/media, WSS, persistence across process restart, distributed ownership, load limits beyond the focused per-AoR check, or production readiness. Gateway acceptance is not proof of device delivery. Rerun against the intended source and configuration before drawing conclusions about another build.
