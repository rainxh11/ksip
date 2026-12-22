# Isolated userspace RTPengine lab

The internal `172.29.92.0/24` network contains KSIP `.10:5060`, Asterisk
`.11:5060`, RTPengine `.12:2223` and the synthetic client `.20:5061`.
No host ports are published. RTPengine runs as uid 10001, without capabilities,
with a read-only filesystem and `--table=-1`; it has no host mounts or Docker
socket. Two separate capture containers share only the relevant network
namespaces and have only NET_RAW added. Asterisk and the client also run
without capabilities. The image is pinned by digest; the third-party RTPengine
image provenance is a separate supply-chain consideration.

After building `ksip:lab` with the native media path and `artifacts/proxy.wasm`,
run `sh lab/media/run.sh` from the repository root on a Linux Docker host. The
preflight exercises NG ping/offer/answer/query/delete independently. SIPp then
covers answered, busy and cancelled calls through KSIP and real Asterisk. A
separate synthetic PCMU call retransmits its INVITE, checks the SDP answer,
and requires echo packets from RTPengine rather than directly from Asterisk.
Captures assert the Asterisk-facing offer uses the relay address and bounded
port range, all four RTP directions traverse the relay, and exactly one NG
operation of each expected type occurs per call. Post-teardown queries require
session removal. Failed and cancelled INVITEs retain their sessions for the
32-second transaction lifetime; the capture checks the final-to-delete delay.
JUnit, synthetic traces and PCAPs are under `artifacts/media`.

This narrow PCMU userspace lab does not prove NAT traversal, kernel forwarding,
SRTP, transcoding, packet loss recovery or production performance.
