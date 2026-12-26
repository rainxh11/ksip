# Reliable provisional response with real Asterisk

This isolated UDP lab exercises a real Asterisk 20.22.0 reliable provisional
response and end-to-end PRACK through the non-root KSIP release server. It uses
the stock compiled `artifacts/proxy.wasm`, one fixed authorized backend and no
media relay. KSIP remains the SIP proxy; the Python client and Asterisk are the
actual dialog endpoints.

The internal `172.29.107.0/24` network contains KSIP `.10:5060`, Asterisk
`.11:5060` and the exact trusted client `.20:5061`. No host ports are published.
The server runs as uid 10001 and Asterisk as uid 1000. All services drop their
capabilities, except the independent capture sidecar's `NET_RAW`.

After the repository's Linux Docker/Forge build has produced the server and
validated proxy component, run from the checkout:

```sh
KSIP_PRACK_SERVER_IMAGE=ksip:reviewed-candidate sh lab/prack/run.sh
```

The runner requires existing `ksip-dev:0.2.2` and
`ksip-media-asterisk:20.22.0` images and never builds, pulls or retags anything.
The Asterisk image is built by the existing pinned
`lab/media/Dockerfile.asterisk`; this lab overrides only PJSIP/dialplan files and
reuses `lab/asterisk/rtp.conf`. `KSIP_PRACK_ASTERISK_IMAGE` can select an equivalent
prebuilt image. The capture reuses `lab/media-fault/capture.py` without modifying
the fault lab, writing Ethernet `peer.pcap` in Asterisk's network namespace.

The shell runner also works under `docker:29-cli` with the checkout and Docker
socket available to that operator CLI. If CLI and daemon paths differ, set
`KSIP_PRACK_HOST_ROOT` to the daemon-visible checkout root. A custom component
can be selected with `KSIP_PRACK_COMPONENT`; specify its corresponding
`KSIP_PRACK_HOST_COMPONENT` when using different CLI/daemon paths. The selected
component must be the actual stock proxy fixture, rather than a PRACK-specific
guest policy.

Asterisk's endpoint requires `100rel`, preserves Contact, and uses ordinary
`Progress()` to emit a reliable 183 with SDP before a two-second wait and Answer.
There is no preceding Ringing application or synthetic provisional response.
The endpoint behavior follows the documented
[Asterisk `100rel` setting](https://docs.asterisk.org/Latest_API/API_Documentation/Module_Configuration/res_pjsip/#100rel).
The runner independently records the real runtime endpoint configuration and
checks its `100rel=required` value and actual Asterisk version.

Extension 100 is the primary single-dialog reliable-183 scenario. Extension 101
uses `Ringing()` with the same two-second pre-answer wait to provide reliable
180 for the separate concurrent SIPp overlay. Both are supported by the stock
proxy component. Merely loading the dialplan creates no extra call, and neither
scenario requires a media relay or a media acceptance result.

The client advertises 100rel, derives RAck from the received RSeq/INVITE CSeq,
and learns Contact and Record-Route from the real provisional response. PRACK
must receive its correlated 200 before the final INVITE 200, followed by normal
ACK and caller BYE/200 using the learned dialog routes. Asterisk's answer-side
wait is bounded and the runner requires zero remaining channels after success.
Client traces and the independent Asterisk-facing capture establish signaling
order and identity; startup order alone does not count as acceptance.

Each run uses a fresh random evidence directory under `artifacts/prack/run-*`
and a unique Compose project. Existing matching project resources cause a
failure before cleanup is installed. Evidence is owner/group-only (`0770`),
with no world access. Probe execution is bounded at 60 seconds; the capture and
client also enforce their own bounds. The exit trap retains logs and channel
state and removes only that run's containers, network and disposable volumes.

This is a narrow real UDP/100rel interoperability gate. It does not establish
early media quality, multi-provisional exchanges, forked early dialogs,
TCP/TLS/WebSocket PRACK, SIP dialog recovery or production readiness.
