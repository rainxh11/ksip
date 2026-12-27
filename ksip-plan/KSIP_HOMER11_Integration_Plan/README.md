# KSIP — HOMER 11 integration plan

**Status:** Codex-ready design and implementation specification, not a deployed or tested SIP server. **Target:** Rust-native KSIP host with WASM routing, data-only TOML/YAML and no language-specific SDK additions.

This is an additive observability specification for the existing KSIP Module Replacement Plan. Replace Kamailio's siptrace/sipcapture responsibilities with native SIP capture and HEPv3 export to a separately deployed HOMER 11. Preserve the original protocol, transaction, deferred routing, media and hot-reload invariants. Use OpenTelemetry for internal execution traces, Prometheus for aggregate metrics and HOMER's upstream UI for historical signaling and call diagrams. Do not fork or clone the HOMER UI.

## Reading order

| File | Purpose |
|---|---|
| [AGENTS.md](AGENTS.md) | Instructions and mandatory invariants for Codex. |
| [01-architecture.md](01-architecture.md) | Integration boundaries, native crate layout, diagrams and data flow. |
| [02-hepv3-wire-and-exporter.md](02-hepv3-wire-and-exporter.md) | Wire specification, encoding, transport, queues and retry semantics. |
| [03-capture-and-correlation.md](03-capture-and-correlation.md) | Exact capture hook semantics and cross-node/TSILO/WASM correlation. |
| [04-security-and-retention.md](04-security-and-retention.md) | Privacy, isolation, redaction, access and retention. |
| [05-configuration-and-performance.md](05-configuration-and-performance.md) | Sample TOML, schema validation, budgets and sizing. |
| [06-homer-asterisk-compose.md](06-homer-asterisk-compose.md) | Docker Compose integration template, upstream configuration, Asterisk and RTCP. |
| [07-otel-and-ui.md](07-otel-and-ui.md) | OTel, metrics, HOMER API and safe UI deep links. |
| [08-roadmap-and-acceptance-tests.md](08-roadmap-and-acceptance-tests.md) | Phased implementation, required test scenarios and performance gates. |
| [09-references.md](09-references.md) | Verified documentation, version checks and open decisions. |

## Key decisions

- Export ordinary SIP messages as interoperable HEPv3 records; do not modify actual SIP signaling or depend on HOMER-specific API behavior to route calls.
- Capture after transport decryption/reassembly, and after final serialization on outgoing sends; distinguish historical observations from routing decisions.
- No network or disk I/O waiting on a SIP worker; bounded queue by bytes and events, explicit loss accounting and isolated exporter.
- HOMER failure does not change call processing, fallback, registration, deadlines or native readiness.
- Native observability, so guest trap, interruption and hot reload remain visible.
- Correlate HEP with internal traces by identifiers; REGISTER may have different Call-ID than INVITE. Do not fabricate protocol messages to connect events.
- Treat capture contents as sensitive; redact before enqueue, make capture opt-in, restrict tenant access and retention.
- No language SDK, guest application project, runtime module loader, new routing language or embedding of the HOMER UI.

## Handoff

Extract next to the existing KSIP specification and code repository. Instruct Codex to inventory existing crates and test harness, read both plans, implement H0–H3 in order, execute the acceptance tests, document gaps and report actual measured results. H0 is early in original P0, with H1/H2 in P1–P3; scale/optional UI in P4. Do not rebuild the core to match suggested crate names.

The ZIP contains Markdown only, including configuration and Compose templates. Resolve real image digests, commands, schema and supported ports against the selected HOMER release/KSIP implementation before running them. No deployment or interoperability test is claimed in this package.
