# Native SIP observation

The server, app workers, probes and upstream bridge send UDP directly. Stream
connections and WebSockets complete writes on their own threads. The SIP parser
supports compact names and bounded framing. Existing CDR, dispatcher, console
and generation state have no HEP exporter or trace pipeline.

The integration owner will add a process-scoped native observer shared by
these boundaries. No guest import, transaction lock, delivery retry or change
to SIP bytes is allowed. A disabled fast path must precede any allocation or
socket inspection. Reject ambiguous endpoints, invalid inputs and over-budget
copies. Restrict storage to a single operator trust domain. Use a strict
allowlist for sanitized copies, retaining searchable Call-ID as sensitive
operator data. Discard bodies and credentials.

Use an independent operator TOML file so guest config digests and rollback
fences cannot restore old export permissions. Stage configuration before
publication. A worker owns one destination for its whole lifetime. Discard
old queued records on change. Use numeric endpoints to bound resolution.
Test independent binary decoding, quotas under concurrency, outage, reload,
real calls, historical search, trace causality, retention and pressure.
A local write never establishes remote receipt.

## Qualification inputs

- [HOMER 11.0.394](https://github.com/sipcapture/homer/releases/tag/11.0.394),
  upstream revision b2531e0, AGPL-3.0, separate service.
  `ghcr.io/sipcapture/homer:11.0.394@sha256:012c98eb84cd96f44e7c95f924a8e60c469fcf6f32552652c3c0a4cb5bd49871`.
  Image reports Homer Core 11.0.394 via `/homer --help`. The
  [release config](https://github.com/sipcapture/homer/blob/11.0.394/examples/homer.json)
  uses HEP UDP/TCP 9060, optional TLS 9061, HTTP UI 8080 and DuckLake.
- Local Linux lab Asterisk 20.22.0 contains res_hep, res_hep_pjsip and
  res_hep_rtcp. Presence alone does not establish interoperability.
- Linux Forge baseline for SIP, transactions and transport passed 372 tests
  on the Docker bridge. Network isolation with no interface failed two UDP
  dispatcher checks with NetworkUnreachable. Use a bridge for wire tests.
