# Synthetic Kamailio media reference

This isolated comparison fixture uses `ksip:benchmark-kamailio` (Kamailio
6.0.1). Mount `kamailio.cfg` at `/etc/kamailio/media.cfg`, override the image
entrypoint with `kamailio`, and pass `-DD -E -f /etc/kamailio/media.cfg`.
It expects the private `lab/media/server.toml` topology and accepts initial
INVITEs only from `.20:5061` to `sip:100@sip.lab.invalid`, forwarding to
`.11:5060` with RTPengine at `.12:2223`. OPTIONS health is local. Dialog
requests are constrained by source, tags and Record-Route; refreshes are
rejected locally with 488 and the corresponding non-2xx ACK is absorbed.
The media relay is deleted on BYE. This is a synthetic PCMU lab fixture, not
an access SBC or a general SIP or media policy.

Run the independent loopback-only smoke without the shared lab network:

```powershell
docker run --rm --network none --entrypoint python3 -v "${PWD}/benchmarks/asbc/media/kamailio:/input:ro" ksip:benchmark-kamailio /input/smoke.py
```

It checks health, denied target, silent unmatched ACK and untrusted ingress.
It does not exercise RTPengine, an answered call, retransmission, CANCEL,
failure cleanup, or interoperability. Rejected and cancelled initial calls
do not currently schedule media deletion; do not use this fixture to claim
the full `lab/media/probe.py` lifecycle suite passes. The call-state TTL is
five minutes, so it is unsuitable for longer dialogs. No codec enforcement,
NAT, concurrency, durability or production security is claimed.
