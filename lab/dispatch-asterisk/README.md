# Two-Asterisk dispatcher lab

This isolated Docker lab uses two pinned Asterisk 20.22.0 instances and synthetic SIP clients. It establishes a dialog with A, drains A, establishes a new dialog with B, and verifies successful BYE on both dialogs while A remains drained. It resumes A and establishes a new dialog to A, then stops A to check health-based selection of B and repeats after A recovers. It asserts INVITE 200, ACK transmission, selected Asterisk IP in SDP and BYE 200. It does not claim RTP media verification or production readiness.

Build the KSIP multi-stage image with `--build-arg KSIP_FEATURES=dns-pin -t ksip:dispatch`, ensure `artifacts/proxy.wasm` exists, then run `sh lab/dispatch-asterisk/run.sh` from the repository root. The test uses a temporary private control volume and dedicated internal network, removed on exit.
