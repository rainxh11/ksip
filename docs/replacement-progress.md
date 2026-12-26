# Replacement progress

The [replacement roadmap](../ksip-plan/KSIP_Module_Replacement_Plan/09-implementation-roadmap.md)
and [test plan](../ksip-plan/KSIP_Module_Replacement_Plan/10-testing-plan.md)
govern release acceptance. This ledger tracks additional work beyond the
initial lab. A row has four equally weighted groups. Source credit requires
reviewed code for the named group. Acceptance credit also requires passing
integrated evidence. A component test alone earns no integration credit.
Totals use 32 groups. These percentages measure coverage, not time or parity.
P5 specialist services require a deployment-specific review before inclusion.

| Area | Source | Acceptance | Four groups |
|---|---:|---:|---|
| P0 protocol | 100% | 75% | UDP admission, reference replay, inbound TCP and mTLS, outbound streams and dialog affinity |
| P0 host | 50% | 0% | Staged relay edits, typed event ABI, deployment conformance, sustained overload and fuzzing |
| P1 dispatch and operations | 25% | 0% | Registry and probes, live selection and drain, topology and dialog events, CDR and admin |
| P1 media | 50% | 0% | Branch reservations, WebRTC and codecs, early and late negotiation, real fork teardown and media |
| P2 access | 75% | 50% | WS and WSS flow transport, revisioned bindings, authenticated registration and NAT, persistent state and disconnect recovery |
| P3 deferred calls | 50% | 0% | Wait index, committed registration to late branch, push and cancellation, reload and failure races |
| P4 operations | 0% | 0% | Cluster ownership, cross-node reconciliation, durable outbox, rolling upgrades and recovery |
| Saylo | 25% | 25% | Fresh backend and provisioning, browser and foreground calls, wake and decline, both transfers and teardown |
| **Total** | **46.875%** | **18.75%** | **15 source groups, 6 integrated groups** |

## Evidence and boundaries

- Linux Docker with `ksip-dev:0.2.2` and 0xtlt Forge v0.2.2 is the KSIP
  test environment. Use `docker build --target dev -t ksip-dev:0.2.2 .`.
  The orchestrator checked a clean archive at `5c92be5` with
  `forge fmt --all -- --check`,
  `forge clippy --locked --offline --workspace --all-targets --all-features -- -D warnings`
  and `forge test --locked --offline --workspace --all-features --quiet`.
  All exited 0, with 305 passing tests and five ignored. Repeat after integration.
- Stream owner, `8a5c1b5`. [Stream lab](../lab/stream-proxy/README.md)
  passed 10 inbound TCP and mTLS checks including reverse BYE and retained
  connection identity. In the subsequent `5f16897` integration, the owner
  ran the isolated stream lab (21/21), strict Clippy and 118 config and
  transaction tests, all exit 0. The checks cover TCP and mTLS, wrong server
  names, disconnects, CANCEL and final response draining. Exact ingress address
  and one upstream are required. Mixed-transport route sets remain unproven.
- Orchestrator. The first all-features check at `cb2e57f` failed at compile
  time after an interface change. With the server adjustment committed in
  `8ceeda0`, the same archive passed Forge formatting, strict Clippy and 386
  tests with six ignored, exit 0. That archive excludes later call integration.
- Upstream registration. `63fd00e` handles Asterisk's Contact-only expiry.
  The owner ran 16 registration and five device tests, exit 0. The
  `cae53f2` synthetic UDP and HTTP integration passed one test including
  flow revocation, binding expiry, bounded retransmissions and denial before
  any PBX send for an unknown device. The focused registration suite grew to
  18 passing tests. NAT traversal and persistent recovery remain open.
- Native late registration. `c07f69a` and `ea5d0f8` passed three engine and
  two coordinator tests. Confirmed-flow append, CANCEL, and timeout were
  checked in process. The gateway-to-device path still needs a live run.
- Private browser bridge. The orchestrator deployed a Forge-built, non-root
  Alpine candidate with the `browser-edge` feature and the scoped policy
  fixture. Two SIP.js clients completed REGISTER after the authenticated
  PBX challenge. A caller-only hangup probe using the Saylo peer harness
  passed decoded audio in both directions and observed ACK on each leg,
  BYE at the target and 200 at the caller. The earlier harness closed both
  peers at once and could mask a missed BYE. Asterisk's target refresh still
  retransmitted. The candidate included work in progress, so repeat against
  a clean build before crediting the full call gate. This test used Asterisk
  WebRTC directly. It does not establish RTPengine media forwarding.
- Host, `9a09a38` and `4c15b69`. The typed 0.2 interface and the restricted
  0.1 registration and INVITE fixture have separate component checks. The
  [fixture](../lab/ws-upstream-policy/README.md) passed its focused Wasmtime
  gate with a private target. This does not prove live guest-directed relay.
- Dispatcher, `69514f0`. The synthetic UDP lab passed 4/4 checks, including
  failover, recovery, and 503 with both targets down. Administrative drain and
  two real Asterisk targets remain open.
- Media, `0001269`. Ten unit tests and two real RTPengine control checks
  passed with PCMA and PCMU. No browser RTP flow was demonstrated.
- WS server, `32dc1ef` and `bced90e`. The local registrar lab passed 19/19
  checks using real WS and WSS listeners. Upstream registration, NAT and
  authenticated calls are separate checks. The native coordinator in
  `a837177` passed a synthetic HTTP and UDP exchange. Device reconnection
  in `f57cac7` passed four focused tests. It is process-local.
- Ingress, `482fdcf`. Forge format, strict Clippy, build, four admission
  tests and one correlation test exited 0. In Docker run
  `python3 scripts/admission_wire.py /cache/forge-target/debug/ksip` and
  `python3 scripts/admission_proxy_wire.py /cache/forge-target/debug/ksip artifacts/proxy.wasm`.
  Both exited 0. The first received 201 of 500 replies and recovered.
  The second observed another source, 180, CANCEL, 487 and ACK suppression
  of retransmissions during drops. The preparse limit also bounds the reserve.
- Reference, `ba9458c`. [Reproduction and hashes](../lab/reference/README.md).
  Five per-proxy checks passed for each proxy. Normalized comparison exited 1,
  with three of four traces matching. KSIP forwarded 180 before 487 in the
  early CANCEL case. The 200 on CANCEL does not finalize INVITE. Keep the
  deviation visible. Repeat from a reviewed commit.
- Runtime, `071dc48`. `forge test --locked -p ksip-runtime --lib` passed 13
  tests. The edited relay API still needs integration and a positive component.
- Dispatcher, `7fd1f8c`. `forge test -p ksip-transport --features dns-hickory`
  passed 29 tests including controlled UDP probing and DNS refresh.
- Media, `8d3defb`. `forge test --offline --locked -p ksip-media` passed 8
  tests. The ignored real relay branch check passed separately. No RTP
  flow or resource reclamation was proven by that control exchange.
- WS, `5efd7a3`. `forge test -p ksip-ws-edge` passed 17 with one legacy
  fixture ignored. Focused Clippy passed. No live registrar acceptance.
- Registrar, `318c9a1`. `forge test --offline --locked -p ksip-registrar`
  passed 17 tests. Flow expiry requires the caller to process disconnects.
- Deferred, `3ffdd49`. `forge test --offline --locked -p ksip-transaction deferred::tests`
  passed 3 tests. The owner still needs transaction append and event wiring.
- Orchestrator. A private copy in the Git- and Docker-ignored cache contains
  the six Android scenarios, Chromium peers, mobile project and backend
  dependencies. Only the identified Coolify service's 19 containers were
  removed. Original volumes and rollback configuration are retained.
  The new Compose projects use fresh volumes. Asterisk schema bootstrap and
  two VoIP migrations exited 0 after a database startup failure was retried.
  Flyway applied 97 migrations across five fresh SQL Server databases.
  All 18 long-running containers were healthy. After the first synthetic
  tenant stalled waiting for Chat, the original provisioning script succeeded
  for a fresh tenant and three test users. Verified account aliases in MariaDB,
  web login and token introspection. The initial pending tenant was retained.
  The headless Android test app is installed. Zero of six call scenarios have
  passed. The new stack is managed by Compose on the VPS, separately from the
  retained Coolify service definition. The backend lab is isolated from the old
  service and does not inherit its public deployment or routing.
