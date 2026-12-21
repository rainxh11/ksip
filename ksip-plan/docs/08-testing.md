# 08 — Test architecture and Docker Compose lab

![Integration lab](../diagrams/10-lab.svg)

The specification includes a Compose blueprint (`../examples/compose.lab.yml`), not a runnable image: KSIP is not implemented. Build pinned Asterisk/SIPp images in the future repository; use reproducible Dockerfiles, checked-in Asterisk PJSIP/dialplan config and SIPp XML scenarios. Do not pull unknown latest tags. SIPp uses private lab network and test-only identities. No external SIP trunk, public listener or production credentials. The test runner exits nonzero on assertion failure and writes JUnit, logs and sanitized PCAP. Docker Compose startup order does not equal readiness; wait on health checks and SIP OPTIONS probes with bounded timeout. Clean volumes between tests except deliberate persistence scenarios.

## 1. Test pyramid

| Layer | Technique | Required evidence |
|---|---|---|
| Protocol unit | fake monotonic clock and mock sender, transition table tests | correct timers, exact outputs and states |
| Parser | corpus, round trip, property/fuzz tests | no panic, bounded resources, semantic fidelity |
| State | deterministic conflict/race/TTL tests, storage adapter tests | atomicity, scope, version and cleanup |
| ABI | actual Rust/Go components with generated bindings | same results, stale handles rejected, quotas |
| Routing | native-language tests against fake host | policy correctness without SIP transport |
| Integration | Wasmtime + real listeners + SIPp + Asterisk | network and lifecycle assertions |
| Fault | deterministic injection, service delays/disconnects | safety under traps, timeouts, cancellation |
| Differential | replay sanitized scenarios against Kamailio | documented equivalent/different behavior |
| Load/soak | reproducible CPS/RPS and concurrency test | latency, resource use, recovery, no leaks |

## 2. Lab topology and fixtures

SIPp runner sends traffic to `ksip:5060` on isolated Compose network. Two Asterisk PJSIP instances respond on separate container addresses; both serve a test extension that answers, holds briefly or echoes, and hangs up. Use endpoint identification by lab IP only, `direct_media=no`, deterministic dialplan; configure transport binding, RTP range and codec. Add SIPp UAS for precise fault cases and forked responses. For registrar test, SIPp UAC registers as `alice` with contact and known lab-only credential, another UAC calls it, SIPp UAS answers. Mock HTTP service provides deterministic auth/introspection and push endpoints, delay/fail/duplicate-operation fixtures; Redis and database used only in advanced suite. RTPengine optional profile and network privileges reviewed separately; SIPp media verification and RTP capture needed for media parity.

Future repository commands (proposed): `make lab-build`, `docker compose -f tests/lab/compose.yml up -d --wait`, `docker compose -f tests/lab/compose.yml run --rm sipp`, `make lab-faults`, `make lab-down`. Compose test runner must wait for dependencies, invoke SIPp with fixed count and deadlines, compare packet traces and native metrics, fail nonzero on unexpected response/timeouts, and collect logs in a host artifact directory. Use unique Call-ID, CSeq, tags and branches per scenario. Distinguish retransmissions from distinct branch attempts. Assert downstream received exact intended number of logical requests and expected route marker.

## 3. Scenario catalog

| ID | Stimulus | Required assertion |
|---|---|---|
| P01 | OPTIONS to local domain | 200 with valid SIP headers and expected generation marker in lab only |
| P02 | malformed start line, header injection, mismatched lengths | no panic; safe rejection/drop; resource caps |
| P03 | Max-Forwards exhausted | correct 483 where applicable; no forwarding |
| P04 | unknown local target | 404; no upstream INVITE; no router fallback |
| R01 | unauthenticated REGISTER | 401 challenge or configured rejection; no binding |
| R02 | valid digest REGISTER, repeat same CSeq/transaction | 200; correct binding, one logical update |
| R03 | wrong password, replay/expired nonce | reject; no binding or relay |
| R04 | contact expiry, wildcard removal, CSeq ordering | expiry/unregister semantics; stale update rejected |
| R05 | multiple contacts/q-values and flow loss | deterministic selection policy, no stale flow use |
| C01 | INVITE -> provisional -> 200 -> ACK -> BYE -> 200 | correct transaction/dialog route sets; Asterisk answered |
| C02 | non-2xx final response then ACK | transaction-layer ACK behavior; no error reply to ACK |
| C03 | retransmitted INVITE while guest delayed | same transaction, no duplicate logical branch or guest decision |
| C04 | CANCEL before downstream final | correct CANCEL matching and response; no late relay; appropriate INVITE termination |
| C05 | CANCEL/200 race | follow SIP semantics; don't discard valid 2xx or generate proxy BYE |
| C06 | parallel fork provisional and final responses | correct aggregation, CANCEL outstanding branches, distinct 2xx/dialogs |
| C07 | upstream timeout/503 then eligible alternative | new branch only by explicit upstream policy; native timers |
| C08 | in-dialog BYE/re-INVITE after Record-Route | proper route set, target and tags; original policy affinity |
| T01 | TCP fragmented/coalesced SIP messages | framing correctness, bounded buffers |
| T02 | TLS peer validation, WSS if implemented | verified transport; correct flow metadata |
| T03 | DNS SRV/NAPTR/transport failure | expected next-hop selection and retry rules |
| W01 | same event, Rust and Go guests | equivalent typed result, real compiled components |
| W02 | guest attempts forbidden capability/stale handle | typed denial, no effect, no secret leakage |
| W03 | infinite loop, trap, memory cap | bounded execution, host responsive, instance discarded |
| W04 | invalid header mutation/reply/duplicate terminal action | all staged edits rejected; no partial commit |
| G01 | activate v2 while call active | old transaction/dialog version, new call v2, no listener restart |
| G02 | candidate bad WIT/config/signature/init | v1 remains active; audit rejection |
| G03 | precommit trap with approved fallback | one logical upstream branch, original snapshot, correct auth |
| G04 | failure after committed SIP send | no blind replay or extra call; native recovery |
| G05 | deliberate 403/404 | no fallback, no auth bypass |
| G06 | rollback, incompatible state | block incompatible rollback; retain old references or recover |
| G07 | canary affinity and concurrent CAS activation | stable per transaction assignment; exactly one activation wins |
| A01 | slow HTTP auth, other calls proceed | no worker starvation; timeout bounded |
| A02 | CANCEL before push/auth completion | late callback ignored, no relay |
| A03 | duplicate/late callback and timeout race | at most one accepted completion, stable op ID |
| A04 | swap while suspended | callback delivered to pinned generation and config |
| A05 | HTTP POST uncertain delivery | no blind fallback replay; reconcile or fail closed |
| S01 | cross-tenant state, SSRF, SQL injection attempts | access denied; bounded parameterized service |
| S02 | artifact zip traversal, oversized upload, bad signature | reject before activation; no filesystem escape |
| S03 | service/key revocation during old generation | immediately enforce revocation where required |
| O01 | repeated swap/drain, high traffic and dependency outage | bounded queues, no permanent pool/reference leaks |

## 4. Advanced ASBC tests

Upstream REGISTER confirmation and rollback (2xx, 4xx, timeout, retransmission, local storage failure); token introspection cache TTL and credential fallback; push parking with 100 Trying and bounded lifetime, contact wake-up and sibling cancellation, duplicate wake-up and cancelled INVITE; presence/BLF/feature subscriptions, NOTIFY route, authentication and token validation; topology hiding round trip and route state expiry; dialog transfer affinity; RTPengine offer/answer/delete under forking, CANCEL and failed calls; DMQ-equivalent distributed registration ownership and stale flow fencing; trace/accounting dedup. Capture normalized semantic traces: method/status, branch count, route target class, required headers, transaction/dialog events, storage effects. Strip volatile branch/tag IDs, timestamps, credentials; compare meaning rather than byte-identical messages. Do not use production keys or send live requests.

## 5. Failure injection and benchmarking

Add test-only fault controls for each journal boundary: before guest, after mutation, before commit, after intent, after send, before completion, during generation activation. Production binary cannot enable unauthenticated fault API. Simulate service failure and remote ambiguous effect; assert no duplicate effect and appropriate ledger record. Run parallel scenarios with deterministic seeds and race scheduler. Include process kill/restart tests separately from router swap and report loss guarantees honestly.

Benchmark native baseline, no-op component, Rust and Go actual routing at identical load and hardware. SIPp rate sweep and soak with warmup, repeated samples; monitor p50/p95/p99, CPS, retransmissions, failures, RSS, guest memory, pool wait, native timer latency and network. Separate no-I/O benchmark from slow I/O. Record hardware, OS, compiler/runtime and exact test commit. No claim of comparable Kamailio performance until evidence exists.
