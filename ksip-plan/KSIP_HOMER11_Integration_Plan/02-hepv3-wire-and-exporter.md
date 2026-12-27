# 02 — Native Rust HEPv3 wire encoding and exporter

## 1. Protocol contract

Use HEP version 3 (HEP3 framing). Encode in byte arrays, not native packed structs. All multi-byte unsigned fields are big-endian. Each frame begins with ASCII HEP3 followed by u16 total length including six-byte frame header. Each chunk consists of vendor u16, type u16, length u16 including six-byte chunk header, and value. Standard fields use vendor 0. Check every length addition and conversion; total frame maximum 65,535 bytes, including all metadata. HEP frame size differs from SIP message size: a valid large SIP message may be too large to encode. Drop its capture, not its SIP send. UDP needs smaller configured datagram cap (IP/UDP overhead and fragmentation risks); prefer TCP for larger records.

| Type hex | Value | Meaning |
|---|---|---|
| 0001 | u8 | Address family, 2 IPv4 / 10 IPv6 |
| 0002 | u8 | Original transport IP protocol (17 UDP, 6 TCP; confirm other transport mappings) |
| 0003 | 4 octets | IPv4 source |
| 0004 | 4 octets | IPv4 destination |
| 0005 | 16 octets | IPv6 source |
| 0006 | 16 octets | IPv6 destination |
| 0007 | u16 | Original source port |
| 0008 | u16 | Original destination port |
| 0009 | u32 | Capture timestamp UNIX seconds |
| 000a | u32 | Fractional microseconds (0–999999) |
| 000b | u8 | Payload protocol, 1 SIP; 5 RTCP (optional, verify collector payload convention) |
| 000c | u32 | Capture agent ID, stable unique configured value |
| 000e | bytes | Optional configured HEP authorization key, not encryption |
| 000f | bytes | Captured payload (sanitized SIP bytes in production) |
| 0011 | bytes | Optional correlation ID commonly used by HEP agents; verify selected receiver/agent implementation before enabling |

The last extension is not required for baseline SIP search. Do not assume arbitrary custom chunks are indexed or displayed. Reconcile extension IDs against upstream protocol examples and selected HOMER decoder, add a compatibility test. Do not invent vendor IDs or silently repurpose generic chunks. Omit compressed payload and custom types until explicitly tested.

Use source/destination IP family from actual socket pair; normalize IPv4-mapped IPv6 consistently, never claim different address family for source and destination in a frame. Keep captured SIP transport distinct from HEP carrier transport (SIP/UDP exported over TCP should retain UDP protocol field). For TLS/WS/WSS capture decrypted message with original underlying network endpoints and IP protocol, record application transport separately in native telemetry; verify HOMER display conventions, no arbitrary IP protocol number for TLS. Address metadata missing/invalid: count/drop HEP frame rather than make up addresses or use exporter endpoint. Capture timestamp at observation, not exporter flush. Check system time before epoch and beyond u32 range; reject invalid metadata. Use monotonic clock for durations/queues.

## 2. API and encoder outline

```rust
// Conceptual native model, not production API.
struct CaptureRecord {
    src: SocketAddr,
    dst: SocketAddr,
    ip_protocol: u8,
    captured_at: SystemTime,
    capture_id: u32,
    protocol_type: u8,
    correlation_id: Option<String>,
    sanitized_payload: Bytes,
}
enum EncodeError {
    Oversize, InvalidAddressFamily, InvalidTimestamp,
    InvalidMetadata, InvalidChunkLength,
}
```

Observation policy, internal IDs, direction and generation are a separate host envelope. HEP encoder is deterministic with explicit auth key parameter; no I/O or hidden current time.

Algorithm:
1. Validate fields and optional auth/correlation lengths; determine address chunks and compute checked total size with caps.
2. Allocate exactly/bounded buffer, append marker and placeholder for length.
3. Append standard chunks in stable order for reproducible fixtures: family, protocol, address pair, ports, timestamp, payload type, capture ID, optional auth/correlation, payload.
4. For each chunk append checked length and bytes; write total length at offset 4.
5. Return immutable bytes; do not retain auth key beyond needed buffer ownership; never log wire payload with key.
6. Tests compare with independent parser/known-good upstream captures, not only self-roundtrip.

Example fixture: IPv4 source 192.0.2.10:5060, dest 198.51.100.20:5060, UDP, capture 1001, sec 1700000000, usec 123456. Family chunk hex 00000001000702; UDP chunk 00000002000711; src chunk 00000003000ac000020a; destination chunk 00000004000ac6336414. Include a synthetic SIP OPTIONS message with CRLF and explicit Content-Length: 0. Golden fixture verify full header length manually/independently and transmit to pinned HOMER; avoid using fixtures with genuine subscriber identifiers.

## 3. Transport and framing

| Transport | Behavior | Design |
|---|---|---|
| UDP | One HEP frame per datagram; no delivery ACK. | Cap datagram length, no app retransmit of best-effort loss; local error count; document PMTU. |
| TCP | Stream of length-prefixed HEP frames, no newline/HTTP wrapping. | Handle partial writes with bounded timeout, coalesce adjacent records if desired, preserve framing on reconnect. |
| TLS | HEP frame stream inside TLS, only if receiver configured. | Certificate validation/SNI, optional mTLS if supported, CA/secret refs, fail closed on invalid trust. |

Do not conflate TCP success with persistence in HOMER. On partial TCP write or timeout reset connection; don't continue sending tail of old frame on a new stream. Outcome may be unknown. Default drop ambiguous batch/frame, account uncertain outcome; no at-least-once guarantee. If safe retry before any send is attempted, bounded by record max age and retry policy; never retry SIP itself. Reconnect with exponential backoff+jitter and cap, resolve DNS outside worker with timeouts; metrics report disconnect state. Stop network retry when disabled/shutdown.

## 4. Resource design

One producer interface (nonawait try_enqueue), bounded MPSC or bounded ring, separate consumer, byte permit and event permit held through batch/in-flight buffers. Drop newest is recommended default (simple, preserves ordered admitted records); drop oldest optional with documented ordering and implementation proof. Queue item count is insufficient alone: cap payload/metadata bytes, batch bytes, connection buffers, worker count, age, and total process capture memory. Pre-reserve before copies, release permits on all failures. Avoid tracking rejected records globally. Accounting conservation: attempted = admitted + filtered + dropped-before-admission when categories defined; admitted eventually exported-local-success or dropped/uncertain or currently retained. Exporter metrics not delivery guarantee.

Use a small bounded batch by count/bytes/flush deadline; individual frames retain their own lengths. Avoid waiting for full batch while otherwise idle. Send task has independent budget, no locks across await. No unbounded reconnect task spawning or disk spool by default. Circuit breaker while sink unreachable may bypass queue and drop with counter; after recovery resume without interrupting native SIP timers. Exporter panics surfaced via supervisor; restart with bounded rate; no crash escalation to SIP host.

## 5. Shutdown, config and errors

Capture enabled/endpoint changes controlled by host service; stage candidate, validate certificate/transport options structurally. Unavailable collector does not fail core readiness. On disable stop admission immediately and discard or drain only under compatible current privacy policy. On security downgrade/tightening discard old queued payloads that violate new policy. On endpoint/credential change close old sender safely; do not redirect old sensitive records to new trust domain. On shutdown stop intake, flush until bounded deadline, account discard, join worker; never block native drain on HOMER. Capture ID remains stable across routing versions; assign distinct IDs for nodes, Asterisk exporters.

## 6. Tests

Unit: exact bytes, independent decoder, IPv6, mixed family, timestamp boundary, auth/correlation with explicit policy, max size and overflow, malformed chunk parser in test harness. TCP: fragmented/coalesced input to mock receiver, partial writes, timeout/reset, no bad frame tails. UDP: datagram boundaries and cap. TLS: trust/name failure, no plaintext fallback. Stress queue count/bytes including in-flight batches; disabled fast path; disconnect and recovery; duplicate/unknown outcome accounting; no SIP blocking while collector stalls. Full integration assertions in 08-roadmap-and-acceptance-tests.md.
