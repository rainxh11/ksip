# Native WS/WSS registrar wire lab

Run from the repository root on a Linux Docker host:

    sh lab/ws-registrar/run.sh

The runner requires the existing KSIP development image ksip-dev:0.2.2,
the ksip-registry and ksip-admit-target Docker volumes, and the previously
built artifacts/rust-production.wasm guest. It uses Forge to build the actual
server with browser-edge, then runs it in the same network-none container.
The test creates disposable SHA-256 Digest credentials and a short-lived TLS
certificate in a temporary directory and never publishes a port or logs them.

It exercises OPTIONS, missing/wrong credentials, nonce use on another
connection, binding ownership, refresh, disconnect cleanup, re-registration,
and denial of an INVITE for both WS and certificate-verified WSS. It checks
that the listener remains responsive after the unsupported INVITE. Results
cover this isolated local registrar profile; they do not demonstrate calls,
SIP.js browser interoperability, media, upstream registration, or production
readiness.
