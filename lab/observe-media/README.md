# Capture across an SDP rewrite

Run `sh lab/observe-media/run.sh` from the repository root with the
[HOMER lab](../homer/README.md) server image, `ksip-dev:0.2.2`,
`artifacts/proxy.wasm` and the [RTPengine image](../media/Dockerfile.rtpengine).
The isolated network uses a single probe with two UDP ports for synthetic
caller and callee, plus a separate HEP listener.

The first four fixture attempts returned 500 before the downstream INVITE.
The PCMU profile only accepts a narrow SDP attribute set. The revised probe
sets its sentinel in the SDP session name and a custom SIP header and binds
KSIP to the interface address so both HEP tuples are known. The media policy
and production parser are unchanged.

The Linux Docker run exited 0. RTPengine changed the offer and answer to the
configured relay address and port range, preserving the markers on the wire.
ACK and BYE completed and the final 200 matched the BYE. The independent
receiver decoded 11 native observations, including a local provisional reply.
The ordered request and response copies had no markers or body and a zero
Content-Length. This checks signaling and relay negotiation. There is no RTP
payload capture or audio quality assertion.
