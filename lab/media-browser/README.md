# Isolated browser, KSIP and RTPengine media gate

This opt-in gate uses a single Chromium caller, a fixed test-only WS-to-UDP ingress, the standalone KSIP media proxy, RTPengine and a fixed synthetic PCMU SIP endpoint. The `172.30.97.0/24` Docker network is internal, has no published ports, and must be available. The ingress admits one call to `sip:100@sip.lab.invalid`, forwards only to the fixed KSIP address, refuses credentials and registration, and pins dialog ACK/BYE to the fixed UAS and KSIP route. It is a test fixture, not a general-purpose gateway. The UAS decodes incoming PCMU and echoes it with its own RTP stream. All addresses and audio are synthetic.

The probe requires browser ICE to select `172.30.97.12`, Chromium's DTLS state and SRTP cipher to be reported, increasing outbound and inbound packet counts, increasing decoded sample counts and audible decoded remote audio, and a separately measured UAS PCMU decode level. It then checks BYE/200 and queries RTPengine until the call is absent. It does not save SIP, SDP, ICE credentials, fingerprints, raw packets, audio or credentials. A `NET_RAW`-only observer in the relay network namespace reports a sanitized NG result and SDP field/codec/address inventory; it never emits raw SDP or ICE values. `offer-shape.cjs` is a separate diagnostic that redacts ICE credentials and fingerprints before printing a synthetic Chromium offer.

The server image supplied to this test must contain an opt-in build with `[media_webrtc]` support and the exact peer pins in `server.toml`. Use a newly built test-only image and a separately generated, validated `proxy-lab` component. The runner does not build or retag either artifact and will not pull missing images. The cached Playwright image must have `/app/node_modules/playwright`; override `KSIP_MEDIA_BROWSER_PROBE_IMAGE` when necessary. The relay image `ksip-p1-sip-relay:mr26.1.1.9` can be prepared by the separate P1 SIP lab without changing shared tags.

For example, from the repository root on a Linux Docker host with the pinned images and populated caches, prepare disposable artifacts from a clean committed revision (choose a distinct tag for each run):

```sh
revision=2ae348c
work=$(mktemp -d)
mkdir "$work/source" "$work/output"
git archive "$revision" | tar -x -C "$work/source"
docker run --rm --network none -v "$work/source:/workspace:ro" -v "$work/output:/output" \
  -v ksip-registry:/cache/cargo -v ksip-admit-target:/cache/forge-target -w /workspace \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  ksip-dev:0.2.2 sh -ec 'forge build --offline --locked -p ksip --bin ksip; cp /cache/forge-target/debug/ksip /output/ksip'
docker run --rm --network none -v "$work/source:/workspace:ro" -v "$work/output:/output" \
  -v ksip-registry:/cache/cargo -v ksip-p1-sip-guest:/cache/guest -w /workspace \
  -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/guest -e CARGO_BUILD_JOBS=2 \
  ksip-rust-sdk:0.1.0 sh -ec 'forge build --offline --locked --manifest-path sdks/rust/Cargo.toml --release --target wasm32-unknown-unknown --features proxy-lab; wasm-tools component new /cache/guest/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o /output/proxy.wasm; wasm-tools validate --features component-model /output/proxy.wasm'
docker build --network none -f lab/media-browser/server.Dockerfile -t ksip-media-browser-server:test "$work/output"
```

```sh
export KSIP_MEDIA_BROWSER_SERVER_IMAGE=ksip-media-browser-server:test
export KSIP_MEDIA_BROWSER_COMPONENT="$work/output/proxy.wasm"
sh lab/media-browser/run.sh
```

The isolated fixture safety tests run without networking:

```sh
docker run --rm --network none -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD/lab/media-browser:/lab:ro" -w /lab ksip-dev:0.2.2 python3 -m unittest -v test_fixtures
```

This gate does not use Asterisk or SIP registration; it does not establish WSS, multi-call behavior, SIP fork handling, NAT traversal, transfer, media quality or production readiness. Chrome mDNS host obfuscation is disabled in this isolated lab so the explicit browser IP allowlist can be checked. Failure or an unexecuted run must not be reported as WebRTC/RTPengine acceptance.

## Recorded isolated run

On 2026-12-26, a KSIP server built from clean source `2ae348c` with Linux Docker `ksip-dev:0.2.2`, Forge v0.2.2 and the locked dependency cache passed this lab twice. The first successful run reported browser PCMU transmit/receive 62/62 packets, 9,600 decoded samples, and 60 UAS-decoded packets. Both runs checked the selected RTPengine ICE peer, connected DTLS and negotiated SRTP, increasing bidirectional counters and decoded audio energy, ACK, BYE/200 and removal of the call from RTPengine. The KSIP binary SHA-256 was `248d4574be3c2f1763ecc05a8a4ea6971d2fda85d58ca948890ad4331a1ec3bd`; the independently built proxy component SHA-256 was `d68d8e0d15bbdd1be3aa5e7460c17da17d4018d72989c468b958386478c7a729`. This is evidence for the fixed synthetic PCMU path described above, not Asterisk or browser-to-browser interoperability.
