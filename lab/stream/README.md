# Isolated TCP and mutual TLS lab

Build the current `ksip:lab` image and `artifacts/rust-production.wasm`, then
run `sh lab/stream/run.sh` from the repository root on a Docker host. The lab
uses an internal 172.29.86.0/24 network and publishes no ports. UDP remains on
5060; separate TCP and mutual-TLS listeners use ports 5060 and 5061. The cert
initializer creates a short-lived synthetic CA, DNS server certificate, trusted
client certificate and unrelated test CA/client. Private keys stay in temporary
Docker volumes and are removed with the project; the CA signing keys never leave
the initializer container. No credentials or certificates are tracked in Git.

The runner checks SIPp TCP and mutual TLS, client verification of the server's
certificate chain and DNS hostname, rejection of absent/untrusted client
certificates, split bodies, two messages coalesced on one connection, ACK
silence, malformed duplicate/missing Content-Length, oversized body lengths,
connection closure and recovery, the five-second absolute partial-frame deadline,
and existing UDP health. JSON, JUnit and
synthetic SIPp traces go to ignored `artifacts/stream/`.
TCP uses the Debian-pinned SIPp 3.7.3 package; TLS uses the upstream x86-64
SIPp 3.7.9 static release, whose SHA-256 is verified in the Dockerfile. The
SIPp TLS invocation supplies the test CA; the independent Python TLS tests
explicitly verify both the DNS hostname and certificate chain. SIPp success by
itself is not evidence of hostname verification.
The Debian SIPp 3.7.3 build did not complete its TLS I/O in this environment;
the TLS check therefore uses the pinned newer release while retaining the
original package for TCP.

The initial server contract handles local OPTIONS and ACK silence only. Routed
SIP, outbound TLS, persistent flow ownership, WebSocket and interoperability
with Asterisk are separate work. Configuration and scenario preparation are not
acceptance evidence until a live run against the matching server passes.
