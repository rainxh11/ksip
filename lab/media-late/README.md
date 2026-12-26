# Delayed-offer RTPengine lab (MED-03)

This isolated Docker lab runs one plain UDP KSIP proxy, one synthetic SIP endpoint, a synthetic caller and real RTPengine. No host ports are published. It uses the normal `[media]` profile with `delayed_offer = true` and no `[proxy.group]`. The fixed subnet is `172.29.97.0/24`; it must be free. Both endpoints use synthetic SDP and PCMU payloads. The relay observer shares the relay network namespace and requires only `NET_RAW`; it reports command metadata and results without recording packets or SDP. The caller queries but never deletes relay state.

The probe requires a bodyless INVITE, tagged 200 with a relay-rewritten SDP offer, and an ACK carrying a relay-rewritten answer. It sends that ACK again, requires the same rewritten SDP at the peer and exactly one successful NG answer. It checks both directions of PCMU through RTPengine, then sends BYE and requires a successful delete and an unknown-call-id query. It requires exactly one offer, one answer and one delete. A passing result is this scenario's evidence only; it does not establish early media, forking, re-INVITE, Asterisk interoperability, failure recovery or production readiness.

On a Linux Docker host, supply the built KSIP image and validated proxy-lab component from the same source revision. The runner does not build or pull images. It also needs `ksip-dev:0.2.2` and `ksip-p1-sip-relay:mr26.1.1.9` locally.

```sh
export KSIP_MEDIA_FORK_SERVER_IMAGE=ksip-media-server:your-revision
export KSIP_MEDIA_FORK_COMPONENT=/absolute/path/to/validated/proxy.wasm
sh lab/media-late/run.sh
```

Fixture checks alone do not demonstrate interoperability:

```sh
docker run --rm --network none -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD/lab/media-late:/lab:ro" -w /lab ksip-dev:0.2.2 \
  python3 -m unittest -v test_fixtures
```
