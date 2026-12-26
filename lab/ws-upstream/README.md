# Upstream WS registration coordinator lab

Run from the repository root on a Linux Docker host:

    sh lab/ws-upstream/run.sh

This isolated, network-none container runs the coordinator against synthetic
loopback HTTP introspection and a scripted UDP SIP peer. Temporary credentials
are created for the test, and no host ports or external services are used.
The runner requires ksip-dev:0.2.2 and the prepopulated KSIP Cargo cache volumes.

It checks the guest-approval boundary, alias mapping, redaction, native Timer E
retransmission, wrong-source response rejection, single Digest retry, restored
client responses, duplicate suppression, disconnect invalidation, timeout and
late-response handling, and stale credentials. It does not run the KSIP server
entrypoint, a browser, Asterisk, or a push service. It is not an end-to-end
interoperability or production-readiness claim.
