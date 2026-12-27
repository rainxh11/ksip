# H0/H1 transport capture checks (SIP-OBS-06/07)

Run from the repository root in PowerShell, with the existing `ksip-dev:0.2.2`
image, `ksip-cache` volume and `artifacts/rust-production.wasm` available. The
cache must contain the intended KSIP executable built through Forge with
`browser-edge,dns-pin` and observation support. This command does not build or
write the shared cache; it copies the executable before starting the test.

```powershell
docker run --rm --network none -v "${PWD}:/workspace:ro" -v ksip-cache:/cache:ro -w /workspace ksip-dev:0.2.2 sh -ec 'cp /cache/forge-target/debug/ksip /tmp/ksip; sha256sum /tmp/ksip artifacts/rust-production.wasm; timeout 90s python3 -B lab/telemetry/transports.py /tmp/ksip'
```

The isolated container runs a real KSIP process with loopback-only listeners and
HEP/UDP collector. The existing stream certificate generator supplies an ephemeral
CA and identities; TLS uses a verified server name and client certificate, and
WSS verifies the same CA and server name. The existing WebSocket fixture frames
messages. Nothing is published to the host; temporary certificates and logs are
removed with the container. The HEP decoder checks chunks and redaction.

For TCP and mutual TLS, each connection sends a CRLF keepalive and a partial
OPTIONS, confirms no capture yet, then sends the remainder and a second OPTIONS
in one write. It verifies the two responses and exactly four HEP records, with
correct Call-ID, source and destination tuples, direction, SIP payload and IP
protocol 6. For WS and WSS, a keepalive and OPTIONS yield a response and exactly
two similarly checked records. The synthetic secret sentinel is absent from HEP
and process logs; HEP payloads start with SIP messages, excluding TLS and WS
framing. Collection includes a bounded quiet period to detect extra records.

Recorded run, 2026-12-27: exit 0; TCP 4/4, TLS 4/4, WS 2/2, WSS 2/2 HEP
records and four passing scenarios. Executable SHA-256:
`a977ba94989a7d8c79ecac418992757c4519c42d60eff8fa9e88ad5878508ca9`;
component SHA-256:
`50de90b85639ccac966f1fdc8668096e34814e6a62e1eddbecb618de6babe01c`.
The executable was supplied from the existing shared cache; this run does not
establish its source revision or reproduce its build. These local OPTIONS checks do
not establish call routing, production interoperability, delivery guarantees,
or exhaustive transport and redaction coverage.
