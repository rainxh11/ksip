# Two-target SIP fork and RTPengine gate

This opt-in Docker lab is a **pending gate**, not acceptance evidence until it has completed against a fork-enabled server. It uses one real KSIP proxy, the existing `proxy-lab` routing component, real RTPengine, two fixed synthetic single-dialog UDP UAS endpoints and a synthetic PCMU caller. All traffic stays on the internal `172.29.98.0/24` network; no host ports are published. The two UASs are deliberately direct trusted endpoints, not downstream proxies or Asterisk. The test-only raw socket observer shares the relay network namespace, has only `NET_RAW`, and reports only NG command, branch and result to the caller. It does not save packets, SDP, call IDs or media.

The gate requires two distinct actual downstream INVITE branches and relay offers; bodyless 180 responses; a winner 200 with relay SDP; an ACK to that dialog; and two-way PCMU packets through RTPengine. It then requires a CANCEL matching the losing Via branch, a deliberately delayed real 487, the transaction ACK, and a successful NG delete specifically for that branch. The losing endpoint sends packets to its deleted relay port while the winner continues transmitting and receiving. Finally the winner sends BYE, gets 200, and the test requires a successful winner branch NG delete and an unknown-call-id relay query. Neither the fixture nor the probe sends delete requests to RTPengine.

The losing endpoint has no SDP answer in this scenario, so this gate cannot show previously established losing-branch media stopping. SDP-bearing provisional responses and early media, upstream caller CANCEL, late or concurrent 2xx, serial routing, PCMA, WebRTC, NAT, Asterisk interoperability and production readiness require separate tests. No such result is claimed here. Gate failure, an unexecuted gate, and fixture unit tests alone are not acceptance.

On a Linux Docker host, provide a separately built server image containing the fork/media runtime and the validated `proxy-lab` WebAssembly component. The server profile uses the opt-in `[proxy.group] media_single_dialog = true` assertion and fixes the only permitted endpoints in `server.toml`; use the same committed source for the server and component. The runner does not build images or pull missing ones. It needs the existing `ksip-dev:0.2.2` and `ksip-p1-sip-relay:mr26.1.1.9` images, and a free `172.29.98.0/24` subnet.

```sh
export KSIP_MEDIA_FORK_SERVER_IMAGE=ksip-media-fork-server:your-revision
export KSIP_MEDIA_FORK_COMPONENT=/absolute/path/to/validated/proxy.wasm
sh lab/media-fork/run.sh
```

Fixture sanity tests, which do not establish relay or server behavior:

```sh
docker run --rm --network none -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD/lab/media-fork:/lab:ro" -w /lab ksip-dev:0.2.2 \
  python3 -m unittest -v test_fixtures
```

On 2026-12-26, the fixture tests passed 4/4. Compose configuration and shell syntax passed. An intentionally pre-feature server (`2ae348c`) rejected the opt-in configuration and the Compose gate exited 1; this negative run verifies no acceptance against that older binary. The fork-enabled positive integration gate has not yet been executed.
