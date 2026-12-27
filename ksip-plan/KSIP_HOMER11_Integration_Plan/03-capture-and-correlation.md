# 03 — Capture points and correlation

## 1. Capture semantics

Native signaling capture is a historical observation of actual traffic crossing KSIP's boundary. It isn't a WASM handler log, a raw pcap of encrypted TCP/TLS frames, or an audit guarantee. One received/framed SIP message normally creates one ingress observation; one successful local send completion creates one egress observation. Exact ordering of send attempts and completion must be documented.

| Hook | Capture after/before | Required metadata |
|---|---|---|
| UDP RX | Complete datagram and validated message framing, before routing/rewrites; bound parse and preserve original bytes. | Source peer, actual local socket destination, receive time, transport. |
| TCP/TLS RX | Complete message after stream framing and TLS decryption; one record per SIP message, not per read/TCP segment. | Connection ID in telemetry, actual endpoints, transport, message bytes. |
| WS/WSS RX | After TLS/WS reassembly and complete SIP message validation; avoid recording WS control frames. | Underlying socket endpoints and actual application transport in telemetry. |
| UDP TX | Final serialized message after all edits, via/route/SDP and Content-Length correctness; observe successful local datagram send. | Chosen local address/port and actual remote, branch if known. |
| TCP/TLS/WS TX | Final SIP bytes before wrapping/encryption, retain bounded sanitized observation until local send completion as feasible. | Reused connection endpoints; timestamp of local completion. |
| Stateless response/host-generated UAC | Same actual transport TX path. | Native operation/correlation ID when known. |
| Retransmission | Same transport hooks for each received/sent message; not a second routing invocation. | Retransmit flag in internal telemetry if available. |
| Malformed or rejected message | Metadata-only event when sanitization or protocol validation fails; optionally valid safe denied requests in HEP. | Failure category; no arbitrary malformed secret-containing payload. |
| Failed or uncertain send | Structured telemetry; distinguish attempted and failed/unknown from sent. | Attempt/effect ID, outcome. No successful egress HEP record fabricated. |

Ensure hook placement doesn't duplicate application and transport-level observations. Test locally generated OPTIONS probes, registrar replies, CANCEL, ACK, timers and native retransmissions without WASM callback. Preserve pre-rewrite RX and post-rewrite TX so operators can see NAT/topology/SDP changes; redaction may change capture copies only. Mark sanitized capture in operator docs and telemetry; don't claim forensic byte-identical capture. Capture defaults disabled and must obey privacy gates.

The local endpoint may differ from advertised address/Via or listener wildcard. Use actual socket metadata, e.g. destination pktinfo when required for UDP; record unknown as unknown in telemetry, not fabricated address in HEP. Capture output is SIP message-level, not TCP segmentation record.

## 2. Correlation fields

| Field | Meaning and lifetime | Where |
|---|---|---|
| Call-ID | Wire SIP header; may be shared across forked dialogs or rewritten by B2BUA/topology. | HEP payload, optional standard correlation field after validation, internal trace if policy permits. |
| tenant_id | Trusted locally resolved ownership, never derive solely from user headers. | Native scope, access policy, traces as permitted. |
| node_id / capture_id | Stable deployment node identity and unique numeric HEP agent identity. | Resource attribute and HEP capture chunk. |
| observation_id | Unique local observation event ID, optional seq and node epoch. | Native event/diagnostic, not invented HEP chunk. |
| connection_id | Host-owned flow lifetime. | Native trace only. |
| transaction_id | Opaque native logical identity, includes owner/epoch. | Host trace; not equivalent to Call-ID. |
| branch_id | Fork/attempt identity, downstream response correlation. | Host trace. |
| dialog_id | Native identifier / SIP Call-ID+tags as permitted. | Host trace; avoid conflating early/forked dialogs. |
| trace_id / span_id | W3C-compatible internal causal trace. | OTel; trace links across related asynchronous events. |
| routing_generation | Immutable application artifact and config generation. | Native span attributes, not inferred from export time. |
| continuation_id | Deferred wait identity. | Native trace/operation event. |
| registration_binding / revision | Eligible committed binding metadata. | Native events, privacy scope. |
| operation_id / effect_id | Pending/committed external call or branch send. | Native event and trace; never log secrets. |

Call-ID search in HOMER works from valid SIP payload and appropriate mapping. Set standard correlation ID to real Call-ID for baseline only if the pinned receiver/peer expects this and privacy allows. Do not put a host trace ID into this field in a way that breaks standard SIP/RTCP correlation. Keep separate protected mapping of call identity to trace IDs and known aliases. No extra SIP header injection solely for tracing. Record alias edges (including topology rewrite or known PBX leg linkage) only from authoritative state; no speculative merging based on same phone number. Use bounded lookup with tenant/time/context filter and collision handling, TTL at least needed for authorized troubleshooting, store out of guest memory.

## 3. Late forking and push

```mermaid
sequenceDiagram
    participant U as Caller
    participant K as KSIP transport + native state
    participant W as WASM generation 42
    participant H as HOMER
    participant T as Trace backend
    participant M as Mobile device
    U->>K: INVITE Call-ID A
    K-->>H: HEP ingress A
    K->>W: Request
    W-->>K: Defer, push intent
    K-->>T: defer.commit / push.submit (A, wait-id)
    Note over K: New routing generation 43 published
    M->>K: REGISTER Call-ID R
    K-->>H: HEP ingress R
    K-->>T: registrar.commit (R, binding revision)
    K->>W: Resume generation 42 (fresh handles)
    K-->>T: continuation.resume (A, link to R)
    K->>M: INVITE Call-ID A
    K-->>H: HEP egress A
    M-->>K: 200 OK
    K-->>H: HEP ingress A
    K-->>U: 200 OK
    K-->>H: HEP egress A
```

This diagram omits ACK, provisional responses and registration response for clarity. HEP and OTel sends are asynchronous and best-effort, not synchronous barriers. REGISTER Call-ID R remains separate from the call A. Record explicit causal edge when committed registration triggers resume. Push token, credentials, HTTP body and continuation state are not traced. A cancellation can win before resume, and no send should be recorded absent actual send. Capture/telemetry generation comes from owner context at occurrence, not latest generation; ingress may not know generation yet, record association afterward using observation/transaction ID without rewriting historical payload. No guest stack retained.

| Internal event | Useful fields |
|---|---|
| route.invocation.start/end/trap | generation, handler kind, elapsed, error class, transaction ID |
| transaction.defer.commit | wait ID, remaining deadline, trigger kind, pinned generation |
| push.intent / result | effect ID, service name, result category; no device token |
| registrar.commit | tenant, binding revision, registration observation ID |
| deferred.resume / canceled / expired | wait ID, trigger, owner, policy revision, linked event |
| branch.planned / committed / send_result | branch ID, target pool member ID, effect ID, outcome |
| relay.offer/answer/delete | session ID, branch, result category |
| generation.publish/drain | generation, artifact digest, failure class |

Never duplicate irreversible business effects because an exporter fails. HEP and OTel are best-effort; durable CDR/outbox separate. Sampling, loss and clock skew can explain incomplete timelines. Native monotonic duration; synchronize wall clocks with NTP, don't assume perfect ordering across nodes.

## 4. Sampling

Default disabled; when enabled prefer consistent per-tenant+Call-ID sampling for full call-flow coherence, using stable keyed hash and configurable rate. Avoid random per-message selection unless explicitly requested. Use stable alias-aware decision when known; independent REGISTER can be sampled differently by policy. Per-method inclusion/exclusion (OPTIONS flood, REGISTER, retransmissions) documented. For error-only tracing, errors may occur after earlier messages; do not promise full failed-call trace unless implementing separately bounded pre-error buffer. Do not keep unlimited raw calls waiting for outcomes. Counters report policy filters separately from queue loss. Redaction must precede export and apply regardless of sample policy.
