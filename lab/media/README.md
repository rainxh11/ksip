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
After the first echo, that established call sends an SDP re-INVITE with the
unchanged remote target, tagged dialog headers, Contact and route set, a fresh
Via branch and CSeq 2. The native media profile currently rejects this refresh
locally with 488. The client sends its non-2xx ACK with the same branch and
CSeq, then requires fresh, distinct PCMU echo through the original relay port.
An SDP UPDATE with a new branch and CSeq 3 must also receive a local 488 and
preserve another distinct echo before CSeq 4 BYE/200 and session deletion.
Captures assert the Asterisk-facing offer uses the relay address and bounded
port range, all four RTP directions traverse the relay, and exactly one NG
operation of each expected type occurs per call. For the established media
call, this remains exactly offer/answer/delete: neither rejected refresh may
allocate another session or tear down the original. All four RTP legs retain
their original endpoints across both failures. The independent Asterisk capture
must contain the original INVITE/ACK and final BYE/200, with no CSeq 2 INVITE,
CSeq 2 ACK or CSeq 3 UPDATE traffic in either relevant direction. A separate
capture check reports refresh leakage even if a later UPDATE times out, so an
older executable's leaked non-2xx ACK cannot be hidden by that timeout.
Post-teardown queries require session removal. Failed and cancelled INVITEs
retain their sessions for the 32-second transaction lifetime; the capture
checks the final-to-delete delay.
JUnit, synthetic traces and PCAPs are under `artifacts/media`.

This MED-05 slice covers preservation after locally rejected SDP refreshes;
it does not cover forwarded refresh rejection or successful renegotiation.
This narrow PCMU userspace lab does not prove NAT traversal, kernel forwarding,
SRTP, transcoding, packet loss recovery or production performance.
