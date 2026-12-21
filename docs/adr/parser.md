# Parser decision: bounded first-slice implementation

Status: provisional, 2026-12-21. An independent, dependency-free parser is used for the first UDP health slice; this is not a conformance or production-readiness claim. It bounds datagram, header section, count, URI and body before accepting an owned message, preserves repeated ordered header names (including compact spelling), and treats bodies as bytes. Serialization normalizes header whitespace. Duplicate Content-Length (including compact l), mismatched body lengths, line folding and control characters are rejected. URI validation checks a limited SIP/SIPS host and port subset and OPTIONS wildcard; it is not full SIP URI or address grammar. Header values are UTF-8 and structured Via/From/To syntax is not fully validated. These interoperability limitations must be addressed before expanding the protocol gate.

## Alternatives compared

| Concern | Independent slice | rsip 0.4.0 | ezk-sip-types 0.6.4 |
|---|---|---|---|
| Headers | ordered, repeated, compact lookup; normalized whitespace | documented ordered Vec and unknown header support | header types provided; fidelity not assessed |
| Invalid, URI and framing | strict single datagram length, limited URI grammar | typed URI, lazy header parsing; framing and malformed cases not independently evaluated | SIP URI and message parser; malformed and framing cases not independently evaluated |
| Limits and allocations | explicit limits, owned strings/body; no allocation measurement | owned header strings documented; limits and allocation profile not measured | bounds and allocations not measured |
| License | first-party, workspace policy applies | crates.io reports non-standard; legal review required | license not independently reviewed |
| Fuzz | deterministic mutation smoke, not coverage-guided | no independent fuzz assessment | no independent fuzz assessment |

Sources: https://docs.rs/rsip/0.4.0/rsip/ ; https://crates.io/crates/rsip ; https://docs.rs/ezk-sip-types/0.6.4/ezk_sip_types/ . This is a preliminary documentation comparison, not a benchmark or compatibility evaluation. Revisit reuse against a sanitized RFC torture corpus, invalid/URI/framing behavior, license review, coverage-guided fuzzing and allocation measurements before implementing general proxy forwarding. Never interpret smoke tests as proof of bounded total process memory or RFC conformance.

Benchmark: `forge run --release -p ksip-sip --example parse_bench` inside the pinned Linux Docker build image. This prints elapsed wall time for 100,000 parses of one synthetic message; warmup, repetitions, hardware, allocations and tail latency are not measured, so the result is only a local baseline.

Local final responses preserve an existing To tag or derive a per-process keyed tag from request fields using `RandomState` initialized once. This gives repeatable responses within one process; the standard library does not promise a cryptographic MAC, cross-restart stability, or transaction state. Local responses reject invalid Via sent-by and ports and malformed or duplicate address tags, using a deliberately conservative address subset; full grammar remains unimplemented.

A bounded standalone arbitrary-input harness is available as `forge run -p ksip-sip --example fuzz_stdin < fixture` in Linux Docker. It reads at most 65,536 bytes, parses with default limits and checks semantic serialization round trips for accepted inputs. It can be driven by a corpus runner or external fuzzer, but is not itself coverage-guided.
