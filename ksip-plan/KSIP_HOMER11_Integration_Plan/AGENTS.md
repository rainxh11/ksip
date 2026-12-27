# Codex task: native HEPv3/HOMER 11 observability

## Requirements

1. Inspect existing KSIP implementation and original Module Replacement Plan; inherit its AGENTS instructions. Treat this directory as an additive specification. Preserve existing host ABI, config conventions and core invariants. Resolve contradictions conservatively and record decisions.
2. Do not create any language-specific SDKs, bindings projects or new guest routing applications; use existing generic fixtures only for integration tests. No WASM import is required to capture SIP. Existing telemetry WIT functionality can be reused for bounded guest logs, not privileged raw SIP capture.
3. Implement a native, independently testable HEPv3 encoder and bounded background export service; use safe Rust and ordinary static dependencies. Prefer existing observability crates.
4. Capture at real transport/message boundaries, including native retransmissions and stateless responses; no separate guest-dependent trace hook required. Keep packet endpoint facts accurate. Never send fabricated SIP just to represent internal events.
5. Do not block, backpressure, retry or alter SIP sends due to capture errors. Exporter threads/tasks isolated and bounded; count every drop/error class. No disk spooling in initial implementation.
6. Redaction is host-owned and happens before exporting/queueing sensitive data; default capture disabled and safe body handling. Capture errors fail closed for data exposure, not call processing. Tenant authorization is independent of Call-ID and capture ID.
7. Distinguish SIP Call-ID, dialog, transaction, branch, request/operation and trace identifiers. Preserve actual SIP payload Call-ID unless deliberate privacy policy redacts it; no misleading pseudo-messages or modified SIP sent to peers. Bound correlation registry lifetime and size.
8. Keep observation and internal decision/commit telemetry separate. Never record a proposed send as successful network transmission. A socket write is not proof of delivery. Do not reroute or replay any SIP transaction because HEP retries.
9. Config is declarative TOML/YAML only. Validate candidate settings and use staged publish; export service is process-scoped, not pinned to a live guest instance. Security tightening applies immediately to newly captured data and queued data according to policy; never keep exporting old sensitive entries just because a call is pinned to old routing.
10. Deploy HOMER 11 as external optional service. Pin tested release, image digest and config schema; verify release's actual ports and API, no mutable :latest in committed CI. Do not assume HOMER 7 or preview examples are compatible. No UI copy or custom fork in initial scope.
11. Use supported upstream Asterisk res_hep modules and real SIPp/Asterisk call flows, synthetic credentials, independent decode and search assertions. Avoid assuming same Call-ID across B2BUA legs. If RTCP support is unavailable, explicitly mark optional test not implemented.
12. Test malformed/oversized records, TCP framing, byte queue bounds, failure/reconnect, capture-disabled overhead, security, native transaction lifecycle and guest generation reload. Measure baseline vs capture-enabled/outage. Never claim test pass if skipped.

## Execution order

- H0: upstream release evidence, encoder and native boundary tests.
- H1: exporter, safe config, HOMER Compose, Asterisk end-to-end.
- H2: internal spans/correlation, deferred and reload tests, TLS / production controls.
- H3: optional RTCP, cluster, metrics dashboards, linked admin UI and capacity testing.

Before coding, inventory files and produce gap list, then implement milestone with tests. Record commands actually run, results and artifacts; report missing features/dependency constraints separately. Add no unrelated module replacement or SDK work.
