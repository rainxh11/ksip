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
| P0 protocol | 100% | 100% | UDP admission, reference replay with one approved difference, inbound TCP and mTLS, outbound streams and dialog affinity |
| P0 host | 100% | 100% | Staged relay edits, typed event ABI, deployment conformance, sustained overload and fuzzing |
| P1 dispatch and operations | 100% | 100% | Registry and probes, live selection and drain, topology and dialog events, CDR and admin |
| P1 media | 100% | 100% | Branch reservations, WebRTC and codecs, early and late negotiation, real fork teardown and media |
| P2 access | 100% | 100% | WS and WSS flow transport, revisioned bindings, authenticated registration and NAT, persistent state and disconnect recovery |
| P3 deferred calls | 100% | 100% | Wait index, committed registration to late branch, push and cancellation, reload and failure races |
| P4 operations | 100% | 100% | Cluster ownership, cross-node reconciliation, durable outbox, rolling upgrades and recovery |
| Private deployment | 100% | 100% | Fresh backend and provisioning, browser and foreground calls, wake and decline, both transfers and teardown |
| **Total** | **100%** | **100%** | **32 source groups, 32 integrated groups** |

[Strict replay](#early-cancel-migration-acceptance) remains **3/4 (75%), exit 1**.
The migration result is **4/4 accepted**, including one explicit exception.
The table combines the named lab runs across revisions. It grants no
production approval or claim of complete Kamailio equivalence.

## Evidence and boundaries

### Desk phone subscription relay

The operator added physical phones to the first cutover on 2026-12-26.
See the [decision](adr/desk-phone-subscriptions.md) and [reproduction
commands](../lab/desk-phones/README.md). Terra 6.1 implemented the guest
fixture, configuration, event header parsing, transaction helper and
synthetic peers. The orchestrator integrated the native relay, registrar
revision checks, bounded policy worker, ingress and completion handling,
then expanded and ran the probes. A separate review identified the
registration refresh and timeout problems. The registrar configuration
already excludes maintenance drain. Subscription replies and tagged
requests now participate in native correlated admission.

- Guest `5440267` passed both SDK profiles, five tests each, with
  `sh lab/desk-phones/build.sh` in the pinned Rust SDK image, exit 0.
- Release source `98ad2c1` built with Forge 0.2.2 using
  `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:desk-events .`,
  exit 0. The Alpine image was 41,058,283 bytes with image ID
  `sha256:8b884bee8a9ae685d5ce32d9b66caeec9425cb5a8c66e51c09fd3eaa33625188`.
  `sh scripts/check_runtime.sh browser-edge` in the read-only runtime
  with all capabilities dropped passed as 10001:10001.
- `KSIP_LAB_SERVER_IMAGE=ksip:desk-events sh lab/desk-phones/run.sh`
  exited 0. `artifacts/desk-XXOeBCIA` contains 19 passing markers.
  The gate includes pending NOTIFY before acceptance, same-phone
  registration refresh, rejected stale traffic after unregister and
  re-register, ten byte-identical retries and replay of the cached 408.
  The first fixture lost the REGISTER challenge because the received-UDP
  registrar prohibits response amplification. The fixture now pads its
  request. The production limit stays in place.
- On the extracted binary, loopback Docker runs of
  `scripts/edge_crossed_bye_wire.py`, `lab/access-server/replay_capacity_wire.py`
  and `scripts/access_server_wire.py` with the existing access fixture
  exited 0 with 18, four and 23 checks respectively. The private client
  runs below predate this binary.
- A first lint run failed on argument count and a complex return type.
  A later compile caught a partial move in timeout handling. The final
  `forge fmt --all -- --check` and
  `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`
  exited 0. A media test needs a private interface, so the initial
  network-disabled package run failed. The repeated package run on a
  Docker bridge passed 408 tests. This subset is included in the full
  `forge test --offline --locked --workspace --all-features --quiet`
  run with 909 ordinary tests, exit 0.
- The [separate fixture commands](#replay-fixture-commands) passed 12
  isolated host and six real RTPengine tests, each command exiting 0.
  Together with the ordinary workspace run this gives 927 distinct
  passing Rust tests. Deferred churn ended with nine zero resource
  counters. The ringing flow remained live for 22 seconds. Both fork
  cases preserved winner media after losing-branch deletion. The
  controlled one-hour no-BYE expiry test confirmed media stopped and
  the relay session was absent. Both relay projects were removed.
- [Offline inventory](release-inventory.md) generation and verification
  exited 0 with five passing tests. The new inventory covers this binary,
  the Alpine package database, root lockfile, desk-phone lab component
  and access test policy. Its SHA-256 is
  `6b9f2e0c67608b055a21fd8aac07b02ff46f209a61bb206e418bd625dcb025f8`.
  The runtime and desk policy hashes matched the independent wire run.
- The 20:34 Terra low review removed the unreferenced standalone probe
  tag and an empty guest volume. Docker's rounded image usage fell by
  about 10 MB. Protected releases, active jobs and shared caches remained.

The copied private Compose definition does not declare the feature-event
provider. The restored lab had 19 containers and no matching provider
name. This does not exclude a remote or differently named service.
The legacy path includes upstream Asterisk registration confirmation,
tenant-specific watch target translation and an authenticated feature
service with state supplied by provisioning. These remain separate gates.
No physical handset, live BLF state, MWI or DND key synchronization was
credited. A denied feature-event request is a negative control only.

### One candidate across the public and private labs

On 2026-12-26 Terra 6.1 and the orchestrator integrated the
[Linux runner](../deploy/lab/README.md). The orchestrator ran the
following checks with the Forge 0.2.2 browser-edge release from
`8cbb8dd`, tagged `ksip:replay-admission`. Its Docker image ID was
`sha256:8ee3b6e19c641e83bc137449e61fc3a3fa34efcf801067603d0e94df1c5daf1d`.
This identifies the server. The public SIP labs use their own Wasm
fixtures. The private lab retained the same deployed access policy,
signed push path and journal throughout the candidate run.

| Gate | Evidence and exit |
|---|---|
| Runner | Linux Docker `sh -n` on the driver and suites and `sh deploy/lab/test-runner-contract.sh` exited 0. Fixtures check input rejection, order, isolation, failure propagation and image drift. |
| Public suites | `sh deploy/lab/run-tests.sh --suite all` with the inputs in the README exited 0. All six result rows and final cleanup passed in `artifacts/plan-all-XXfKNEFh`. |
| Basic and media | Asterisk A and B passed 7/7 each and drained. RTPengine NG lifecycle passed, followed by 8/8 media checks including bidirectional RTP and isolation after a rejected refresh. |
| Deferred and cluster | Ten process gates passed, including live branches, offline devices, journal capacity and repeated churn. Both cluster gates passed against the candidate and older `ksip:outbound-f882fe3`. The restart upgrade and rollback lose live calls on process death. |
| Reference and faults | 84/84 validator tests. Strict 3/4, exit 1. Only early CANCEL differed. Kamailio 6.0.1 sent CANCEL 200 and INVITE 487. KSIP forwarded one INVITE 180 between them. The [approved decision](adr/early-cancel.md) and independent checks passed 4/4, exit 0. All five fault checks passed, including a single branch across seven timeout INVITEs. |
| Private web | The private forwarding runner exited 0 in all ten modes. Two direct calls, four forwarding conditions, original answer, two DND cases and two-way mute passed. Settings were restored, temporary rules removed and Asterisk idle after each case. |
| Private mobile | Headless `Invoke-KsipCalls.ps1 -Scenario all` exited 0 on the loopback run. Both transfers and all four push and foreground answer/reject cases passed. The three [signaling and media audits](transfer-media.md) exited 0. Two REFERs, five NOTIFY transactions, five audio/mute checks, both background checks and 12/12 post-handoff receiver windows passed. |
| VPS rollback | Recreated only the idle edge on the original release. Verified the original image, unchanged policy and journal mount, UID/GID 10001, zero restarts, 19 lab containers, five contacts and zero calls and channels. Removed the temporary VPS tag, both transfer archives and test tunnels. |
| Packaging and overload | The [runtime and inventory checks](release-inventory.md) exited 0 with 16 Alpine packages and five inventory tests. The Docker loopback `python3 scripts/p0_stress.py /tmp/ksip` run exited 0 with 64 malformed inputs and 20/20 recovery probes. Sampled RSS rose from 5376 to 5384 KiB. |

**Retries and unresolved behavior.** An earlier standalone deferred run
finished its checks but the driver exited 2 after an edit during execution.
Running reference and faults concurrently also collided on a fixed subnet.
The complete serial run above used unchanged scripts and unique projects.
The first Android attempt exited 1 after three successful cases when the
emulator lost its controller connection during push accept. The retry
used a fresh suite and a reverse loopback mapping for the test controller.
The private wrapper now manages this mapping. Its cleanup was syntax
checked after the run. The passing run used a manually managed mapping.
The original application checkout was untouched.

The attended transfer received an UPDATE between consultation ringing
and final answer. The phone returned 403 in both runs. The first run
also recorded a crossed BYE with a handset 403 and two successful local
BYEs during attended teardown. The passing run used a remote BYE with
200 followed by a local BYE with 200. A different order does not resolve
the earlier rejection. The first run logged two SignalR errors, the
second zero. The marker audits cannot prove dialog identity or uninterrupted
audio during intentional hold.

**Deployment scope.** Review of the private web and Flutter clients found
REFER notifications and application presence through chat/SignalR. It
found no active SIP SUBSCRIBE or PUBLISH calls in those clients. The legacy
phone configuration separately supports feature keys (`as-feature-event`
for forwarding and DND) and conditional `dialog` and `presence` relay for
registered desk phones. Those routes and their event service have no
equivalence evidence here. Do not enable unrestricted subscription relay
or treat a successful web DND call as a desk-phone synchronization test.
The public reference scenarios do not compare the full private deployment.

### Additional candidate checks

Terra 6.1 provided the initial crossed-call and traffic probes and the
[security matrix](security-boundaries.md). The orchestrator added reverse
response ordering, timing measurement, assertions and the services profile
and ran these Linux Docker checks on the same release.

- `sh deploy/lab/run-tests.sh --suite services` exited 0. All 12 SIP
  cases passed in `artifacts/plan-services-XXJloCKc`. REST and both SQL
  adapters passed positive and negative fixtures. Both application users
  were denied writes. Stopping the real databases produced HTTP 503 with
  no completed SELECT on each adapter. The test restored the databases
  before the SIPp run. It used fixed test adapters with scoped credentials.
- [Crossed BYE](../lab/access-server/README.md#crossed-bye-and-pre-answer-update)
  exited 0 under Docker with no external network. The test used the binary
  extracted for the inventory and the existing access policy fixture.
  All eight combinations of BYE arrival order, response order and handset
  status preserved the original transactions. Eight other dialogs ended
  independently. The early UPDATE rejection and cleanup checks passed,
  for 18/18 checks. This tests delivery of 403, without changing it to 200.
- The first direct load run and `sh deploy/lab/run-tests.sh --suite load`
  each exited 0 with 180/180 SIPp calls and zero active channels or calls
  on Asterisk A at the end. Both used three 60-call batches at one call
  per second. The four timing parser tests passed with
  `python3 -B -m unittest test_load_probe` in the mounted lab directory.
  The final runner contract and shell syntax checks exited 0.
- The security matrix was checked against 34 existing paths and 21 test
  function names. It records a source review. Deployment controls and
  independent security review remain open.

| Run and batch | p50 ms | p95 ms | p99 ms | KSIP memory after batch |
|---|---:|---:|---:|---:|
| Direct 1 | 52.577 | 56.829 | 57.950 | 2.938 MiB |
| Direct 2 | 52.712 | 56.912 | 58.154 | 2.938 MiB |
| Direct 3 | 50.063 | 54.297 | 58.961 | 2.938 MiB |
| Runner 1 | 50.067 | 55.284 | 58.538 | 3.168 MiB |
| Runner 2 | 49.886 | 56.999 | 62.222 | 3.379 MiB |
| Runner 3 | 49.621 | 53.444 | 57.975 | 2.934 MiB |

The timing endpoints are the first outbound INVITE and first matching
inbound 200 at SIPp. Each p99 is the maximum of 60 samples under the
nearest-rank rule. Evidence is under `artifacts/load-XXnhghAc` and
`artifacts/plan-load-XXHAoiAN`. Memory snapshots are from Docker stats.
Production concurrency, peak resource use and a long soak remain unmeasured.

### REGISTER replay capacity and dual-device calls

On 2026-12-26 Terra 6.1 implemented the private SIP.js peer, the public
marker audit, the initial quota check and the wire test. The orchestrator
implemented the private call driver and isolated signed event receiver,
added the staged registration check and negative audit cases, reviewed
the changes and ran the Docker and private VPS checks.

**Failure and fix.** Each fresh SIP.js Registerer uses a new Call-ID.
The first six scenarios used 16 mobile Call-IDs for one address of record.
Two subsequent registration attempts on the ACK release failed with 502.
The first was during setup of the after-answer test. The second occurred
when B joined the refresh test. Both cases passed on fresh attempts after
older history expired. Those failed logs are retained privately.

The [wire gate](../lab/access-server/README.md#register-replay-capacity)
isolated the cause. The original image forwarded the excess request,
received a grant and returned 502. In `8cbb8dd` the access owner checks
replay capacity after authorization and before forwarding. It accounts
for live staged registrations of the same AoR, deduplicates retained IDs
and rechecks at commit. The cap remains 16. Cancellation releases the
staged slot without evicting replay history. This change addresses replay
capacity only. Other commit errors can still fail after an upstream grant.

| Linux Docker command or gate | Result |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --offline --locked --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet` | All exited 0. 903 passed, 18 run separately. The first focused offline WS invocation exited 101 because the default cache lacked critical-section. Mounting the existing ksip-registry at /cache/cargo resolved it. |
| [Separate host and relay commands](#replay-fixture-commands) | All exited 0. 12 loopback host cases and 6 real RTPengine cases. The deferred call run ended with all nine resource counts at zero. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:replay-admission .` | Exit 0. Alpine 10001:10001, 40,867,611 bytes. Image ID `sha256:8ee3b6e19c641e83bc137449e61fc3a3fa34efcf801067603d0e94df1c5daf1d`. |
| `python3 -Bu lab/access-server/replay_capacity_wire.py KSIP POLICY` in Docker without networking | Exit 0 on the new binary, 4/4. Capacity, cached 503 without additional introspection or PBX traffic, higher-CSeq refresh and independent AoR. The ACK release exited 1 after forwarding the excess registration and returning 502. The first fixture attempt used an invalid desktop alias and both processes rejected startup. The corrected fixture uses the identity and its permitted mobile alias. |
| `scripts/access_server_wire.py`, `scripts/topology_wire.py`, `lab/parking/offline_devices_wire.py` with the extracted candidate | All exited 0. 23 access, 24 topology and 10 live or offline device checks. The last gate used typed-fork-allow.wasm. |

#### Replay fixture commands

The [isolated host procedure](#lost-confirmation-of-a-successful-relay-delete)
used `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --skip real_relay_is_deleted_on_native_dialog_expiry_without_bye --test-threads=1 --nocapture`.
For the two internal media networks, run one relay service at a time from
`lab/media/rtp-flow.compose.yml` and `lab/media/compose.yml`. Use
`forge test --offline --locked` with `-p ksip-media --test rtp_flow` on
the first network, then `-p ksip-media --lib` and
`-p ksip --all-features --test media_expiry` on the second. Append
`-- --ignored --test-threads=1 --nocapture` each time. Use the
[expiry environment](adr/rtpengine.md#expiry-and-definite-non-delivery).
Both projects and networks were removed. This totals 921 Rust tests
on the candidate, including 903 ordinary tests.

#### Private dual-device procedure

Use the ignored private harness only. Check zero calls and channels, the
access release digest and the policy digest before installing an isolated
override. The override substitutes a signed event recorder, an ephemeral
key and a separate journal. Keep the real push gateway and its device
bindings isolated from synthetic devices. The private PowerShell runner
uses the Android test mutex and sends credentials via stdin. It starts
three Chromium SIP.js peers inside Linux Docker and uses loopback tunnels
to the isolated VPS services. The caller and both devices authenticate
against the real private identity service. A and B share one mobile AoR
and have distinct device identities and WebSocket flows.

Run the private `Run.ps1 -SshTarget <lab> -Case <case>` sequentially.
The candidate ran register, live, late-a, late-b, cancel and
cancel-before-wake. Then overflow reproduced the 17th Call-ID and
received exactly one 503 with no binding event. The test recreated
only the idle candidate edge to isolate the next cases from the saturated
history. Refresh, after-answer and wrong-wake all passed. The restart
is not evidence of natural expiry. The registrar test covers that with
a simulated clock. The original release's nine cases also passed, with
the two failed attempts and retries described above.

| Candidate cases | Observed result |
|---|---|
| register, live | Both peers registered and refreshed. With both online, both rang and B answered. No wake was sent. |
| late-a, late-b, refresh | B registered after A rang. Either device could win. Refresh produced no extra branch. The losing device completed CANCEL/200, 487 and ACK. |
| cancel, cancel-before-wake | No new branch after cancellation, including when both devices registered later. |
| after-answer, wrong-wake | B received no INVITE after A answered or when B presented A's wake marker. A could still answer with the correct marker. |

The six answered calls passed three decoded windows on each receiver,
36/36 total. Every window required at least ten additional packets,
300 ms of decoded duration and 0.0001 additional audio energy. The
driver checked branch and wake correlation before discarding identifiers.
The candidate receiver accepted 42 signed events with zero errors. The
[audit](../scripts/dual_device_audit.py) checks ordered frame markers
and counts. Raw SIP identifiers and wake tokens are absent from the logs.
Wake totals rely on the driver's assertions. This exercises real WS,
Asterisk and media with a simulated push receiver. It does not prove
two simultaneous handset wakes or push-provider delivery.

In network-disabled Linux Docker run the following from `scripts/` with
the nine private logs mounted read-only at `/evidence`.

```sh
python3 -B -m unittest test_dual_device_audit test_transfer_media_audit test_transfer_audit test_call_suite_audit
python3 -B dual_device_audit.py /evidence
```

Both exited 0. All 54 tests passed. For each release the gate counted
37 successful registrations before PASS, 27 successful cleanup exchanges,
11 device INVITEs and seven paired wake and cancellation events. Overflow
is a separate assertion and is excluded from those nine logs.

After both runs the orchestrator restored the ACK release with its
original policy, gateway and journal. All 19 lab services were running.
The edge was non-root with zero restarts. The PBX returned to five
contacts, zero channels and zero calls. The temporary receiver, key,
overrides in use, uploaded image archive, disposable remote images and
SSH forwards were removed. The 19:33 local cleanup review by Terra 6.1
low found no disposable resources and recovered zero bytes.

### Basic Compose entry point

On 2026-12-26 Terra 6.1 supplied the Compose services and probe entry
point. The orchestrator implemented the project wrapper, reviewed the
fixtures and ran `sh deploy/lab/run-tests.sh --suite basic` from
[the lab guide](../deploy/lab/README.md). Commit `5498d15` uses the
existing SIPp, Asterisk and Wasm proxy fixtures. The release was built
using the multistage Forge 0.2.2 Dockerfile with browser-edge enabled.

The first run passed seven traffic checks but exited 1 after a stray
carriage return made the final here-document terminator invalid. The
failure path retained service logs and removed the project. The corrected
run exited 0 with 7/7 checks per assignment and 14/14 overall. The image
ID for both was `sha256:cf475409db1e5f8cd9d5b6f00438e9b627423d7a800ad7e8f720721f3541bda2`.
In each assignment the selected PBX processed four calls, with one branch
per call. The other processed zero and its capture contained only the
24-byte pcap header. Both had zero active calls and channels before each
teardown. No project containers, networks or volumes remained.

Separate Linux Docker negative checks rejected an unknown suite, a target
and config mismatch, stale output and a second run on the same evidence.
The stale log remained intact. A separate wrapper check rejected unsupported
suite names. The shared entry point currently covers only basic proxy
traffic. Other profiles retain their dedicated commands and require
integration before the full unified runner contract can be claimed.

### Headless Android bridge measurements

On 2026-12-26 the orchestrator ran the private PowerShell wrapper
`Invoke-KsipCalls.ps1 -Scenario all` with the bound headless emulator and
the existing isolated VPS access edge. The image matched `ksip:ack-85625ff`.
Terra 6.1 implemented the browser monitor and negative audit cases. Sol 6.1
reviewed the previously reported UPDATE. The orchestrator added the phone
markers, independent checks and [procedure](transfer-media.md) in `6e4549c`.
The Flutter and browser changes are confined to the ignored copy.

The run exited 0. Browser audio, both transfers, both push and both
foreground cases passed. The Linux Docker command in the procedure passed
44 tests and all three log audits, exit 0. Both registered browser sessions
remained pinned when established before confirmation. The blind target
was first established during transfer. The prior ACK retry was a negative
control. Its original signaling audit still exited 0 while the stronger
audit exited 2 with no measurement markers.

| Android transfer | Caller / target samples | Longest observed intervals between packet increases | Maximum sample spacing | Decoded receiver windows |
|---|---:|---:|---:|---:|
| Unattended | 18 / 15 | 216 / 403 ms | 217 ms | 6/6 |
| Attended | 13 / 13 | 218 / 218 ms | 219 ms | 6/6 |

Across 12 post-bridge windows each receiver gained 30–31 packets,
600–610 ms decoded duration and 0.581432–0.591123 totalAudioEnergy.
These are measurements after the bridge settled. The sampling intervals
cannot prove gapless handoff during hold or identify individual speakers.

The full log recorded five bidirectional audio and mute checks, two
background disconnects, two REFER transactions, five NOTIFY transactions
and three successful local BYEs. During attended teardown an inbound BYE
crossed the two outbound BYEs. The phone sent 403 to that inbound BYE
and received 200 for both local requests. The earlier consultation UPDATE
403 did not recur. The earlier trace showed the phone returning it after
180 and before the final 200. Its SIP library gates UPDATE on confirmed
sessions. Neither rejection was converted to a success by the proxy.
No SignalR error was reported. All raw logs stay private.

All 19 private services remained running. The edge had zero restarts.
Three dynamic contacts initially remained after client shutdown. The last
two reached expiry before the PBX removed their rows. A later read of the
synthetic tenant's realtime contact table found zero dynamic contacts.
The PBX returned to five baseline contacts, zero calls and zero channels.
The harness tunnel was closed and all eight forwarded ports plus the
controller port were free. The 18:28 local Docker review recovered zero
bytes. Unattributed volumes and images required for labs or rollback were
left intact.

### Direct registered WebSocket calls

On 2026-12-26 the orchestrator reviewed and integrated Terra 6.1 SIP,
configuration, registrar, proof and wire work and Sol 6.1 transaction and
negative test work. The orchestrator connected the server and validated both
security modes. Source commits span `f4d5ae3` through `f882fe3`, with the
[wire lab](../lab/ws-registrar/README.md) in `ad58c6a`. The
[decision](adr/registered-websocket.md) limits the four supplemental checks
to an isolated native registrar. They do not change the historical 32 groups.

| Linux Docker check | Evidence |
|---|---|
| Forge 0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 900 passed, 18 isolated. The focused 12/12 `ksip-transaction --test registered_web` cases are included once. |
| Forge `test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --skip real_relay_is_deleted_on_native_dialog_expiry_without_bye --test-threads=1 --nocapture` | Exit 0. 12/12 host and access fixtures. |
| Forge `test --offline --locked` with `-- --ignored --test-threads=1 --nocapture` for `-p ksip-media --test rtp_flow`, `-p ksip-media --lib`, `-p ksip --all-features --test media_expiry` | All exit 0. 3 + 2 + 1 real RTPengine cases on the two isolated lab/media networks. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:outbound-f882fe3 .` | Exit 0. Alpine, 40,858,092 bytes, user 10001:10001. |
| Both registrar wire commands and both Python runs against the binary extracted from that image | Exit 0. 19 conventional, 8 direct registration and 8 call cases. Includes registration moves, priority, ACK, BYE, CANCEL and forged or stale caller denial on WS and WSS. |
| Negative control using the Alpine binary from `ksip:prack-media-6ebdf32` | Expected exit 1 after the original 19 passed. The first negotiated response lacked Require outbound. |
| `KSIP_REFERENCE_SERVER_IMAGE=ksip:outbound-f882fe3 sh lab/reference/run.sh` with the proxy guest and Kamailio 6.0.1 | Exit 0. 84/84 validators, both live legs and independent capture checks passed. Raw strict 3/4, exit 1. Migration 4/4, exit 0. Exactly one extra 180 arrived between 200 CANCEL and 487 INVITE, with a measured forwarding delay of 0.179 ms. |

Early fixtures failed because a second Python import randomized the Digest
credential, a sibling used stale sequence state and a non-2xx ACK remained
queued. Corrected tests share one credential and consume protocol responses.
The stale caller uses a fresh transaction. The 17:58 local Docker cleanup
review found no safe disposable resources and reclaimed zero bytes.

Before the bridge instrumentation, the private Android call test and C#
forwarding sources matched the upstream checkout. The six phone scenarios
still do not assert simultaneous sibling wake or a second late registration.
The isolated profile did not redeploy the private edge.

### Private deployment browser forwarding and server DND

On 2026-12-26 Terra 6.1 audited the private test copy and provisioning
API. The orchestrator adapted the copied SIP.js browser peers and exercised
the five behaviors in `CallForwardingTests.cs` through the deployed
`ksip:ack-85625ff` access service, Asterisk and the private AGI. The browser
runner used Linux Docker, the existing test tenant and authorized loopback
tunnels to the VPS. The access image digest matched the running container.
The direct registrar profile and its local test release stayed separate.

Run `Invoke-Forwarding.ps1 -SshTarget $target -Scenario $case` from the
ignored private copy as described in its private `FORWARDING.md`. The browser
captures log methods, directions and status codes. The tests require one
initial delivery on each intended leg, real decoded audio on both ends of
answered calls and both BYE responses. All of the following commands exited
0 with registration and removal confirmed on each connected browser.

| Case | Observed result |
|---|---|
| `control`, `direct` | Both synthetic destinations answered independently. |
| `Unconditional` | Only the forwarded destination received an INVITE. |
| `Busy` | The first endpoint returned 486 before the destination was invited. |
| `NoResponse` | The ringing leg received CANCEL, returned 200 and 487, and received ACK before the destination INVITE. |
| `Unavailable` | The first endpoint had no live browser. Asterisk recorded CHANUNAVAIL and the AGI chose Unavailable. |
| `answer` | The original callee answered. The Busy destination received no INVITE. |
| `dnd` | Server DND returned 486 with neither callee receiving an INVITE. |
| `dndBusy` | Server DND bypassed the original browser and the Busy destination answered. |
| `mute` | Each sender disabled its live audio track separately, then re-enabled it. The remote side decoded silence and recovered sound while the opposite direction stayed active. |

For `mute`, both receivers initially measured about 2.132 units of
WebRTC totalAudioEnergy growth over 2.2 seconds. During the 2.1-second
mute windows, growth fell to about 0.000000125 on the muted direction
and stayed near 2.035 on the reverse path. Decoded duration increased by
at least 1.5 seconds. After unmute the two receivers gained 1.938 and
1.948 respectively over two seconds. This checks track behavior at the
receivers. It does not exercise a phone or React mute button.

The initial browser runs found a tenant check using the administrative
header instead of the enterprise GUID, unauthenticated unregister requests
and a race between the browser session ending and receipt of 200 BYE.
Use the fixture's GUID-to-VoIP-code conversion, pass the explicit SIP.js
unregister request headers and wait for both BYE responses. An initial Busy
run returned 486 to the caller. The AGI was using inherited tenant rules.
The corrected test selects extension rules for conditional cases as in
the original C# fixture. The server policy stayed unchanged.

Each run removed its own temporary rule by verified ID and restored
inheritance. The API can disable DND but cannot restore a null value.
The DND wrapper restored the original NULL with a guarded single-row
update on the synthetic tenant, refreshed the service cache and compared
the entire extension snapshot. Asterisk finished each case idle.
The ten final logs contain 52 successful REGISTER responses across
26 registration and removal pairs. There were no registration failures.
The final check found the original five PBX contacts, zero channels,
zero calls and zero edge restarts. The three test-only forwards were closed.

These were SIP.js calls over WS with production private services in a test
deployment. The scenarios use a browser for the mobile account's desktop
identity. They grant no credit for xUnit execution, private WSS, phone
media, multi-device wake or fresh Android testing of this deployment.

### Early CANCEL migration acceptance

On 2026-12-26 the project owner [approved one extra 180](adr/early-cancel.md)
in `00675e4`. Sol 6.1 implemented the migration gate and failure tests.
The orchestrator corrected the validator mount, reviewed the decision,
ran both modes and integrated `dc745d4`. The first packaged attempt stopped
with nine path errors before wire tests. Both final runs executed the
same 84 validators in the frozen lab tree, including 23 migration tests.
All passed. The original comparator, SIPp scenarios, Kamailio configuration
and KSIP early-CANCEL forwarding behavior remain unchanged.

Both [reference runs](../lab/reference/README.md) used Linux Docker,
`KSIP_REFERENCE_SERVER_IMAGE=ksip:prack-media-6ebdf32` and
`KSIP_REFERENCE_COMPONENT="$(pwd)/artifacts/proxy.wasm"`. The validated
component SHA-256 was `daf07d33587c183683fab7914f81e7ec4e49b8d53c9a763e35d7541e7cb289c7`.
The runner verified the installed Kamailio package `6.0.1-1+deb13u2`,
its embedded configuration and 21 reviewed inputs.

| Command | Strict comparison | Migration | KSIP 180 delay | Runner exit |
|---|---|---|---:|---:|
| `sh lab/reference/run.sh` | 3/4, exit 1 | 4/4, exit 0 | 0.303 ms | 0 |
| `sh lab/reference/run.sh --strict` | 3/4, exit 1 | 4/4, exit 0 | 0.194 ms | 1 |

Both 5/5 probes, both independent transaction reconstructions, the KSIP
provisional check, the after-ringing strict comparison, the exact
difference diagnosis and cleanup exited 0 on both runs. Early CANCEL
produced 200 CANCEL then 487 INVITE on Kamailio. KSIP forwarded one 180
between those events. Retransmission, the successful-answer race and
timeout matched. The runner records both verdicts in `outcome.txt` and
preserves the unmodified `compare.log`. Running
`python3 -B migration_gate.py OUTPUT_DIR` on a copy of the live evidence
in network-disabled Docker exited 0. Removing the reference caller PCAP,
changing the timeout comparison or changing the package version on
separate disposable copies each exited 1. This closes only the tracked
P0 reference group.

### Reliable early media on both fork branches

Sol 6.1 and the orchestrator integrated the [transaction changes](adr/transaction.md#reliable-responses-from-multiple-backends)
and six regressions in `6ebdf32`. The orchestrator separated early state
from the final response cache so finalization releases the SDP rewrite.
Lab teardown, peers and [dual early audio](../lab/media-fork/README.md#reliable-early-audio-on-both-branches)
landed in `5c11bbb`, `b42dd53` and `5473093`. The first control used
Supported where the synthetic peer required Require and stopped before
183. After correcting the INVITE, the previous release
`ksip:prack-fork-856433c` passed early audio but failed at PRACK/200,
exit 1. This UDP profile allows bodyless PRACK on an offered fork.
It excludes further offer/answer negotiation inside PRACK.

| Linux Docker command or profile | Result |
|---|---|
| Forge 0.2.2 in `ksip-dev:0.2.2`, `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet`, `forge build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0 each. 871 passed, 18 fixture-dependent tests run separately. |
| Same isolated fixture commands as [two-backend PRACK](#two-backend-reliable-provisional-responses) | Exit 0. 12 host and WebSocket tests with networking disabled, six real relay tests across three isolated Compose runs. 889 Rust tests total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:prack-media-6ebdf32 .` | Exit 0. Alpine 3.24.3, UID/GID 10001, 40,773,144 bytes, image ID `sha256:d68844a1044d2866cb6b9a1f4be150738fd3775449fb382cfb7cadf0ae9b0291`. |
| Extracted release with `scripts/prack_fork_wire.py`, `scripts/prack_wire.py` with and without `--configured-alternate`, `scripts/fork_challenge_wire.py` and `scripts/redirect_wire.py` | Exit 0. 35 fork checks, 47 configured-alternate checks, 46 single-peer checks. Challenge and redirect regressions passed. |
| `python3 -B -m unittest -v test_fixtures` in `lab/media-fork` | Exit 0, 12/12. |
| `KSIP_MEDIA_FORK_SCENARIO=prack-a sh lab/media-fork/run.sh` and repeat with `prack-b` using the release and proxy component above | Both exited 0. Each had two early bidirectional PCMU streams, equal RSeq 17 and PRACK CSeq 2, cached retransmissions, sibling CANCEL/487, winner ACK/BYE and uninterrupted winner media. Each observed eight NG operations and zero remaining relay sessions. |

The seven prior `lab/media-fork/run.sh` scenarios also exited 0 on the
same release. Baseline, early, early-loser, overlap, late-200, caller-cancel
and cancel-timeout each ran on a fresh internal network. The timeout
case returned exactly one 408 at 32.008 seconds and released both relays.
The local tests did not redeploy the private deployment or requalify its phone clients.

### Two-backend reliable provisional responses

Sol 6.1 and the orchestrator extended [native PRACK routing](adr/transaction.md#reliable-responses-from-multiple-backends)
and added nine deterministic tests in `856433c`. The orchestrator added
the unused alternate regression in `570f892`. Sol implemented the
[ten-flow UDP probe](../scripts/prack_fork_wire.py) in `5f3c229` and
the [two-PBX lab](../lab/prack-fork/README.md) in `cddab10`. The
orchestrator reviewed and integrated the code, fixed tag ambiguity,
separated retransmission wakeups from overall timeouts, corrected the
capture target and required a completed audit before lab success.

On `ksip:prack-b2bc844`, merely configuring a group caused a valid
single-route PRACK to time out. The two-PBX controls both received
two reliable 180 responses. Neither PBX observed a PRACK. The first
control exposed an early wakeup assertion in the probe. The corrected
control with B selected failed on a real 603. The first implementation
passed seven engine cases but failed an additional test when A changed
tags before B reused the new tag. Both orderings now fail closed, with
a separate test for an already distinct sibling. The initial A-winner
candidate call succeeded but its audit exited 1. It expected the
policy's group selector as the outgoing URI. The corrected check
requires the exact configured target emitted by `proxy::translate` on
both sockets. No routing or capture data was changed for this correction.

| Orchestrator check in Linux Docker | Evidence |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 865 regular Rust tests, including all 20 PRACK tests in the transaction crate. The [isolated profiles](#lost-confirmation-of-a-successful-relay-delete) passed 12 host and WebSocket tests and six real relay tests, exit 0. 883 Rust tests in total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:prack-fork-856433c .` | Exit 0. Alpine 10001:10001, 40,771,972 bytes, image ID `sha256:e8b207a13efc700fb917c5927ee8532027f11f358898fc95241a7b6650ea3f74`. |
| `python3 -Bu scripts/prack_fork_wire.py KSIP_BINARY artifacts/proxy.wasm OUTPUT_DIR` using the extracted release in network-disabled `ksip-dev:0.2.2` | Exit 0. 35 checks across 10 flows. 18 logical INVITE branches, 13 PRACK transactions and eight confirmed dialogs closed. Covered equal sequence numbers, crossed replies, ambiguous tags, CANCEL, late second 2xx, serial failover and redirect. |
| Same executable and guest with `scripts/prack_wire.py`, `scripts/fork_challenge_wire.py` and `scripts/redirect_wire.py` | Exit 0. Original single-target probe passed 46 checks. With `--configured-alternate` it passed 47 checks, including silence on the alternate. All seven challenge cases and 15 redirect cases passed. |
| `KSIP_PRACK_FORK_SERVER_IMAGE=ksip:prack-fork-856433c KSIP_PRACK_FORK_WINNER=A sh lab/prack-fork/run.sh` and repeat with B | Both exit 0. Three caller checks and the independent capture audit passed per run. Both reliable 180 responses received matching PRACKs before answer. Sibling CANCEL/200/487/ACK and winner ACK/BYE/200 completed with both PBXs idle. Each audit rejected swapped files, opposite winner, truncation and a modified RAck INVITE CSeq on disposable copies, exit 1 each. |
| [Release replay](../lab/reference/README.md) with the same release and proxy component | 61 validators, both probes, both reconstructions and after-ringing comparison passed. The strict comparison and runner exited 1 with the known early-CANCEL 180 difference only, 0.241 ms on KSIP. Cleanup exited 0. |

The stock policy, guest ABI and private edge are unchanged.
This extends plain UDP signaling. It does not establish reliable
provisional support on access flows, streams, or the RTPengine profile.
This result predates [approval of the early-CANCEL difference](adr/early-cancel.md).

### Reliable provisional responses and PRACK

Sol 6.1 implemented [bounded SIP headers](../crates/sip/src/reliable.rs)
in `0bd8b63`, [native correlation](../crates/transaction/src/prack.rs)
and [transaction tests](../crates/transaction/tests/prack.rs) in
`b2bc844`, and the probes in `596f97b`, `41365a0` and `289304f`.
The orchestrator reviewed and integrated the implementations, enforced
unambiguous payload metadata and fixed the SIPp ACK transaction link.
The [protocol decision](adr/transaction.md#reliable-provisional-responses-on-the-fixed-udp-route)
describes the fixed single-backend profile, retained sequence state
and scope of acknowledgments crossing a final response.

On the prior Alpine image `ksip:restart-fb099e3`, the same real Asterisk
lab exited 1. Its caller trace contained nine PRACK sends and the
Asterisk capture contained none. Asterisk retransmitted its reliable
183 and the caller ultimately received 603. The candidate retained
the same guest and configuration. The first transaction runs exited
101 because a fixture required the plain proxy to reject an opaque
body. The corrected tests verify byte preservation for SDP and binary
bodies and reject duplicate Content-Type. One intermediate Clippy run
caught a then-unused fixture helper. The first SIPp run exited 1 before
sending calls because the ACK lacked SIPp's `ack_txn` association.
The corrected XML keeps a distinct ACK branch on the wire.

| Orchestrator check in Linux Docker | Observed result |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 856 regular tests including seven header and eleven transaction cases. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:prack-b2bc844 .` | Exit 0. Alpine 3.24.3, user 10001:10001, 40,760,565 bytes. Image ID `sha256:d3bb08b340e4eb1dc1e84018ea968bf7d2af7e99eaba1169843d80526bf0ca16`. |
| `python3 -Bu scripts/prack_wire.py KSIP_BINARY artifacts/proxy.wasm OUTPUT_DIR` in `ksip-dev:0.2.2` with network disabled and the extracted release | Exit 0. 46 checks across 17 flows, including the final spoofed 183 case. Covered malicious or stale identities, lost responses, two reliable responses with reversed PRACK completion, sequence boundaries and both CANCEL orderings. |
| [Asterisk 20.22.0](../lab/prack/README.md) via `KSIP_PRACK_SERVER_IMAGE=ksip:prack-b2bc844 sh lab/prack/run.sh` | Exit 0, 3/3 checks. Asterisk capture confirmed one logical INVITE, reliable 183, matching PRACK, PRACK 200 before INVITE 200, ACK and BYE/200. Zero active channels. |
| [SIPp 3.7.3](../lab/prack-sipp/README.md) via `KSIP_PRACK_SERVER_IMAGE=ksip:prack-b2bc844 sh lab/prack-sipp/run.sh` | Exit 0. Eight overlapping calls to extension 101, eight reliable 180 responses acknowledged, eight successful calls, zero failures and zero remaining channels. |

These signaling checks exclude RTP quality, WS and TLS PRACK, forking
and early SDP negotiation through RTPengine. No change was deployed
to the private deployment. The tests extend the existing UDP group and do not resolve
the strict reference difference.

The [isolated Forge profiles](#lost-confirmation-of-a-successful-relay-delete)
passed twelve guest and WebSocket tests and six real relay tests, exit 0.
The three Rust profiles total 874 tests. On the same extracted release,
`python3 -Bu scripts/cancel_window_wire.py KSIP_BINARY artifacts/proxy.wasm`
exited 0. A 180 and three 183 responses after early cancellation did
not extend the deadline. One 408 arrived at 32.004 seconds and the
subsequent ACK and late 487 produced no additional caller final.

### Strict replay with reusable build inputs

Sol 6.1 implemented the [reference runner](../lab/reference/README.md)
in `7265523`. The orchestrator ran `sh lab/reference/run.sh` twice in
Linux Docker. One run used `KSIP_REFERENCE_SERVER_IMAGE=ksip:prack-b2bc844`
and `KSIP_REFERENCE_COMPONENT="$PWD/artifacts/proxy.wasm"` in a minimal
copy containing the two lab directories and the component. The other
used the default fresh builds in an archive of the tracked build inputs at
`7265523`. Both produced the same component SHA-256,
`daf07d33587c183683fab7914f81e7ec4e49b8d53c9a763e35d7541e7cb289c7`.
Each run built its probe once, recorded input identities and removed
the disposable tags and project, cleanup exit 0. A malformed component
control exited 1 before either proxy ran.

Both runs passed 61 validator cases, both 5/5 probes, both transaction
reconstructions, the KSIP provisional gate and the separate strict
after-ringing comparison. Both original comparisons and wrappers exited
1 with three of four traces matching. After the early CANCEL, KSIP
forwarded a 180 in 0.290 ms with the reused release and 0.221 ms with
the default build. Kamailio 6.0.1 suppressed it. Both sent 200 for
CANCEL and 487 for INVITE. The exact difference diagnostic exited 0
on each run. The original comparison and independent forwarding
requirement remain unchanged after approval.

### Durable relay ownership after a crash

The orchestrator reviewed and integrated Sol 6.1 work on the [strict
read-only query](../crates/media/src/lib.rs) in `b892155`, [private journal](../crates/ksip/src/media/recovery.rs)
and server configuration in `fb099e3`, [abrupt worker loss](../crates/ksip/tests/media_crash.rs)
in `58e402d`, [restart and storage failure tests](../crates/ksip/tests/media_restart.rs)
in `3a10787` and the [live restart lab](../lab/media-restart/README.md)
in `a295848`. The orchestrator added clean reopen verification and the
[combined reload profile](../lab/media-reload/README.md) in `6b633d3`.
The [operator notes](adr/rtpengine.md#durable-relay-reservations) describe
the opt-in directory, single-owner assumption and capacity limit.

The previous image `ksip:reload-0ffb868` rejected the new configuration,
exit 1. The first Clippy run found one nested condition, exit 101.
It was collapsed before the passing runs. A controlled UDP peer withheld
an offer reply while the parent killed the child that sent the packet.
The reopened journal retained the reservation. Neither the original tag
nor a fresh tag sent another packet. Separate tests covered checkpoint
interruption, exclusive locking, mutation, bounded history, uncertain
results and storage failure after a real UDP dispatch. A post-send failure
stayed indeterminate and emitted a single failure notification.

| Orchestrator check in Linux Docker | Evidence |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --offline --locked --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 838 regular Rust tests passed including 17 new recovery cases. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:restart-fb099e3 .` | Exit 0. Alpine 10001:10001, 40,724,309 bytes, image ID `sha256:0662cbcf3891eeba33473923a32ef9b26d300bfa9aaa92819269d7c6b088ce25`. |
| `sh lab/media-restart/run.sh` | Exit 0. 9/9 checks on both runs. The final runner verified a clean reopen as well. Startup slot counts were 0, 1 and 0 on the same volume. |
| `KSIP_MEDIA_RELOAD_RECOVERY=1 KSIP_MEDIA_RELOAD_SERVER_IMAGE=ksip:restart-fb099e3 KSIP_MEDIA_RELOAD_SKIP_BUILD=1 sh lab/media-reload/run.sh` | Exit 0. NG smoke, 8/8 Asterisk checks, ordered retirement and no journal errors. Fresh audio returned at 35.605 seconds after generation 2 retired. |
| `KSIP_MEDIA_FAULT_SERVER_IMAGE=ksip:restart-fb099e3 sh lab/media-fault/run.sh` | Exit 0, 8/8 on the original profile. A disposable copy with the restart lab's `[media_recovery]` and a private `/var/lib/ksip/media` tmpfs (uid and gid 10001, mode 0700) passed 8/8 as well. Only the restart lab tested a persistent volume across process loss. |

The [isolated Rust profiles](#lost-confirmation-of-a-successful-relay-delete)
added 12 loopback host and WebSocket tests and six real relay tests,
all exit 0. The total was 856 distinct Rust tests. The first loopback
run stopped in the late-fork fixture with `access endpoints overlap`,
exit 101. The fixture had allowed UDP and TCP to select the same numeric
port. The exact pair from the failed temporary directory was unavailable.
The orchestrator fixed the allocator in `8af5ec7` without changing server
validation. In Linux Docker, `python3 -B lab/parking/test_listener_ports.py`
passed two deterministic collision and exhaustion checks and
`sh -n lab/parking/run-reload.sh` exited 0. The full loopback rerun
passed including the five late-fork and five held live approval cases.

The crash lab killed KSIP with SIGKILL and observed exit 137 without an
OOM event. The synthetic peer, caller and real RTPengine stayed up.
Captures verified ten native commands, including exactly two read-only
recovery queries and no automatic replay. The caller received 500 on the
same-tag retry and a distinct-tag attempt against a live session. All
four media legs retained their original ports across six audio checks.
An unrelated call succeeded. The probe removed only its original relay
session to simulate expiry. KSIP required a matching absence response
before admitting a replacement with a different caller tag. Both new
calls completed BYE and cleanup. The lab verified zero remaining sessions.

This protects relay ownership in one fixed UDP profile. SIP transaction
and dialog recovery, automatic orphan expiry, loss of the full store
and distributed failover remain outside this evidence. The local release
was not deployed to the private edge. Strict reference replay remains 3/4.

### Signed routing reload on a live media dialog

Sol 6.1 supplied the [transaction races](../crates/transaction/tests/media_reload.rs)
in `80bcc65`, journal generation tracking in `4842048`, fixed-profile
configuration and signed-candidate tests in `0ffb868`, and the live
[media reload lab](../lab/media-reload/README.md) in `f9fd0f0`.
The orchestrator integrated retirement checks and the listener restriction
in `91c8654`, added reconciliation assertions, and extended the live test
to keep the call up until generation 2 retired. See the
[ownership and configuration limits](adr/rtpengine.md#signed-routing-reload-with-plain-media).

The old `d0953b5` archive with the new reload tests passed 12/14 and
failed both positive media configuration loads, exit 101. The first
shared-target rerun retained that error. A package-specific
`forge clean -p ksip-config` followed by recompilation passed all 14.
The private UDP fixtures failed with network unreachable under
`--network none` and passed on a Docker bridge. Two coordinator
assertions initially expected one generation entry per session.
The journal holds one per operation. The corrected assertions require
the exact generation for offer, answer and delete. The original Compose
runner used an unsupported `run --no-build` flag, exit 1. The corrected
runner passed, then passed again with the longer dialog check below.

| Orchestrator verification in Linux Docker | Outcome |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 821 regular tests passed. Includes four configuration, four transaction and three journal tests added here. |
| [Split isolated profiles](#lost-confirmation-of-a-successful-relay-delete) using the same commands and component fixtures | Exit 0. 12 host and WebSocket tests on loopback only, plus six real RTPengine tests on private networks. 839 Rust tests total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:reload-0ffb868 .` | Exit 0. Alpine user 10001:10001, 40,567,579 bytes, image ID `sha256:d44d4d283d2e06d9c7707f19cab58a9f62cf1b7c4f55e25e987923737f232a39`. With the combined profile and `--listen 127.0.0.1:55060` the process rejected the override, exit 1 as required. |
| `KSIP_MEDIA_RELOAD_SKIP_BUILD=1 KSIP_MEDIA_RELOAD_SERVER_IMAGE=ksip:reload-0ffb868 sh lab/media-reload/run.sh` with prebuilt lab tools | Exit 0. NG smoke and 8/8 checks passed. Two successful calls, one INVITE and one offer/answer/delete sequence per call. Both denied calls received 403, with no Asterisk or NG effects. Zero active channels and calls, zero server restarts. |

Generation 1 retained its original dialog across signed denial, rejection
of a correctly signed invalid component and signed rollback to generation 3.
The caller replayed the original INVITE at 0.836, 1.912 and 2.846 seconds.
Generation 2 retired first. At 35.430 seconds the caller proved fresh audio
after the original INVITE retention window. Capture checks found all four
RTP legs on unchanged ports across seven phases. Generation 1 retired
after BYE and relay cleanup. The separate controlled UDP test covers
unconfirmed deletes. The real signed reload run used a responsive relay.
This is a local fixed UDP release. the private deployment and strict
early-CANCEL comparison remain unchanged.

### Lost confirmation of a successful relay delete

Sol 6.1 implemented the [restricted reconciliation rule](adr/rtpengine.md#lost-confirmation-of-a-delete)
integrated by the orchestrator in `06141a5`. It adds a single read-only
query for an uncertain delete on a confirmed independent session. The
query carries only the command and original Call-ID. Its cookie has a
separate prefix and keeps the session nonce and unique job identifier.
A reply must match the cookie and contain only the two required fields
of the relay's exact absence response. Branch-specific sessions, unresolved
negotiations and errors before dispatch are excluded. This does not
recover uncertain state across process restarts.

The orchestrator ran the new [coordinator tests](../crates/ksip/tests/media_delete_reconciliation.rs)
from `2790837` on a separate target directory against the `709c3c5`
archive. Both failed, exit 101, because there was no query. The updated
coordinator passed both tests on a private Docker interface. It rejected
same-key reuse while the query was pending. Only confirmed absence
allowed a new owner and generation. Live, unanswered and ambiguous
responses kept the reservation. Repeating those failed operations sent
no new effect or query. These checks use a test UDP peer.

The [real NG lab](../lab/media-fault/README.md) is separate. The initial
negative run reproduced the missing query, but a concurrent capture read
also failed with `ENODATA`. Sol added a retry for that filesystem error
within the existing deadlines. The orchestrator reran the final executable
fixture from `c1ad7a0` on both images and checked the candidate's file
hashes against the tested copy.

| Linux Docker verification | Observed result |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet` and `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 810 passed, 18 isolated. Includes nine new media tests and two coordinator tests. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:ng-06141a5 .` | Exit 0. Alpine 10001:10001, 40,554,834 bytes. Image ID `sha256:9f85ee96d5f22062e057febbeead48f880539b0a24f0992b5620e0eb2c37c98e`. |
| `sh lab/media-fault/run.sh` using `KSIP_MEDIA_FAULT_SERVER_IMAGE` and `artifacts/proxy.wasm` | `ksip:media-a27b76d` exited 1, passing the original six and failing both new query checks. `ksip:ng-06141a5` passed 8/8, exit 0. The native query followed the successful delete by 1.022758 s. Independent captures showed one offer, answer, delete and query, and the matching absence response. The unavailable case issued no query. |
| [RTPengine expiry](adr/rtpengine.md#expiry-and-definite-non-delivery), `ksip-media --lib` and `ksip-media --test rtp_flow` with `--ignored --test-threads=1 --nocapture` | Exit 0. All six isolated relay tests passed. The no-BYE gate observed ten packets in each direction both before and just short of virtual expiry and none after deletion. |
| [Asterisk media](../lab/media/README.md) and [fork lab](../lab/media-fork/README.md) with `ksip:ng-06141a5` | Exit 0. NG smoke and 8/8 Asterisk checks passed. Three additional fork reruns passed for late 200, overlapping answers and cancellation after early media. No sibling lost audio after cleanup. |

The orchestrator verified 828 distinct Rust tests. The loopback-only
command below passed all 12 tests, exit 0. The churn fixture ended with
all nine resource counts at zero. The WebSocket ringing flow survived
keepalives beyond 20 seconds and then declined successfully.

The isolated tests require **two network profiles**. The first attempt to
run every ignored test in the two host packages on Docker `--network none`
exited 101 after nine passes because the new expiry test lacked an NG
endpoint. Moving the entire set to the relay network exited 101 because
the churn and admission fixtures correctly rejected a network interface.
The [expiry command](adr/rtpengine.md#expiry-and-definite-non-delivery)
with `-p ksip --all-features --test media_expiry` passed on the private
relay network. It is counted once in the six relay tests above.

For the other twelve, use `ksip-dev:0.2.2` with `--network none` and the
repository mounted at `/workspace`. The shell below runs inside the
container. Set `g` to the [built parking generations](../lab/parking/build-generations.sh),
`legacy` to the [default WS policy](../lab/ws-upstream-policy/build.sh)
and `fork` to the WS policy built with `KSIP_WS_DEFERRED=1` and
`KSIP_WS_LATE_FORK=1`. Both policies use the default loopback target.
The Rust SDK and host conformance components must be built first.

```sh
cd /workspace
export KSIP_ARTIFACTS=/workspace/artifacts
export KSIP_TEST_COMPONENT=$KSIP_ARTIFACTS/rust.wasm
export KSIP_HOST_CONFORMANCE_COMPONENT=$KSIP_ARTIFACTS/host-conformance/guest.wasm
export KSIP_WS_POLICY_COMPONENT="$legacy" KSIP_RACE_FORK_COMPONENT="$fork"
export KSIP_PARKING_GENERATION_OUTPUT="$g"
export KSIP_PARK_ALLOW_COMPONENT=$g/allow.wasm KSIP_PARK_DENY_COMPONENT=$g/deny.wasm
export KSIP_RACE_COMPONENT=$g/typed-registration-only.wasm
export KSIP_RACE_WAKE_COMPONENT=$g/typed-allow.wasm
export KSIP_RACE_LIVE_COMPONENT=$g/typed-live-allow.wasm
forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- \
  --ignored --skip real_relay_is_deleted_on_native_dialog_expiry_without_bye \
  --test-threads=1 --nocapture
```

The launcher now defaults to the verified release in `40a9ec8`.
The orchestrator repeated the eight real NG checks with no environment
overrides, exit 0. This local media profile is independent of the private deployment
access deployment. The VPS remains on the separately verified ACK image.

### Media session expiry and lost control replies

Sol 6.1 added [lifetime regressions](../crates/transaction/tests/media_lifetime.rs)
in `e6ccc1c`, the [NG fault lab](../lab/media-fault/README.md) in
`286ddbf` and a real relay expiry test in `dd0a2d9`. The orchestrator
reviewed and integrated the transaction changes in `b74dd22` and
host coordinator changes in `a27b76d`. The [ownership rules and
reproduction steps](adr/rtpengine.md#expiry-and-definite-non-delivery)
distinguish definitely unsent offers from uncertain operations.

Against the `38a667e` archive the final lifetime suite failed four
of five tests in a separate target directory, exit 101. After the
INVITE transactions drained, the public scheduler returned no deadline
for normal, delayed and forked dialogs. A separate explicit rejection
of the first SIP send in the engine API left the relay without cleanup.
The server's periodic tick already checked dialog expiry, and its
dispatcher configuration excludes media. These are engine API findings.
The first shared-target candidate run reused the earlier compiled
transaction library and reproduced the original three failures. A scoped
`forge clean --offline -p ksip-transaction` rebuild passed. The initial
network-disabled full run exited 101 in the two private-address discovery
tests in `media_late_proof`. The full run on a Linux Docker bridge passed.

| Orchestrator verification in Linux Docker | Observed result |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0, 799 passed, 18 isolated. Includes 5 lifetime tests, 18 fork media tests and 25 host media tests. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with the original isolated guests, plus live `ksip-media` profiles `--lib` and `--test rtp_flow` | Exit 0. All 12 isolated host and 5 relay tests passed. |
| MED-06 · `forge test --offline --locked -p ksip --test media_expiry -- --ignored --test-threads=1 --nocapture` | Exit 0. One more isolated test, 817 Rust tests in total. The production engine and coordinator delivered 10 PCMU packets each way before and just short of one hour on a controlled monotonic clock. With no BYE, expiry deleted the real session. Independent NG queries found it absent. Subsequent RTP and stale completions did not revive it. This is not a wall-clock soak. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:media-a27b76d .` | Exit 0. Alpine 10001:10001, 40,538,080 bytes, image ID `sha256:16ff0144c4f6429a507f41244e6647ff93f4315a4982388c0e193dfcbe145f21`. |
| MED-07 · `sh lab/media-fault/run.sh` with `KSIP_MEDIA_FAULT_SERVER_IMAGE` set explicitly and validated proxy guest | Exit 0. The committed probe passed 6/6 on both `ksip:ack-85625ff` and `ksip:media-a27b76d`. The latter returned 500 after 1.076 s for a lost successful offer reply and 1.097 s for an unreachable NG destination. One offer and one cleanup attempt per failed call, no downstream SIP, successful PCMU on the next call and no remaining real session. Packet captures verified the positive NG query before the lost-reply cleanup. |
| [Asterisk media](../lab/media/README.md) and [fork profiles](../lab/media-fork/README.md) with the candidate and proxy guest | Exit 0. NG smoke, all eight Asterisk media cases and seven fork scenarios passed. Two unanswered branches yielded one 408 after 32.005 s and no remaining relay sessions. |

The fault lab verifies behavior shared with the earlier image. The
unit tests separately exercise queue refusal, an already waiting
delete, and uncertainty during cleanup. An unanswered delete remains
reserved in the bounded in-memory journal. The fixture's independent
query does not clear that reservation. No crash recovery or automatic
reconciliation credit is granted. the private access deployment and the
strict early-CANCEL comparison are unchanged.

### ACK routing and rejected media refreshes

Sol 6.1 supplied the packet assertions in `d39eee7`, the ACK regressions
in `15a29ee` and the transaction changes integrated by the orchestrator
in `85625ff`. See [dialog rules](adr/transaction.md#dialog-acks-and-refused-media-changes).
The pre-fix archive at `1405b07` failed six of the original nine new ACK
tests, exit 101. With the same media probe, `ksip:routes-3b39a59`
passed its NG smoke check but failed the suite, 5/8, exit 1. The target
capture contained an ACK for re-INVITE 2 even though Asterisk had never
received that request. The caller then timed out waiting for UPDATE 3.

The first integration build required a test fixture to initialize the
new sequence fields. Two older tests also used CSeq 2 to acknowledge an
INVITE with CSeq 1. The workspace run exited 101. Sol corrected those
fixtures in `a14884c`, explicitly testing that the incorrect ACK is
dropped before the correct one succeeds. The orchestrator verified
the following in Linux Docker. All commands in this table exited 0.

| Check | Evidence |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet` and `build --offline --locked -p ksip --bin ksip --features browser-edge` | 787 passed and 17 isolated. Includes ten ACK cases, 13 edge cases and eight UPDATE cases. The focused reruns are counted once. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with guest fixtures and the two live `ksip-media` profiles (`--lib` and `--test rtp_flow` with `--ignored --test-threads=1 --nocapture`) | 12 and five passed respectively. Total 804 Rust tests across the three profiles. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:ack-85625ff .` | Non-root Alpine 10001:10001, 40,532,557 bytes. Image ID `sha256:431ffb442f495f0d339daa600238da9bc4e0fd2ccf76bc3cf053f3828e37e86f`. |
| SIP-01, SIP-05 · [two PBXs](../lab/asterisk/README.md), [mixed streams](../lab/stream-asterisk/README.md) and [re-INVITE](../lab/refresh/README.md) | Seven checks on each selected Asterisk target. Seven mixed TCP/mTLS checks included four calls and zero orphan channels. SIPp completed the positive re-INVITE, 200/ACK and BYE with distinct branches in the target capture. |
| SIP-02, SIP-08 · [UDP](../lab/sipp/README.md) | 20 checks including five SIPp scenarios, malformed and oversized headers, 483, ACK silence, repeated Via and recovery. |
| SIP-04, SIP-06, SIP-07 · [media fork](../lab/media-fork/README.md) using `KSIP_MEDIA_FORK_SCENARIO` | Seven independent Compose runs passed. Scenarios were `late-200`, `overlap`, `baseline`, `early`, `early-loser`, `caller-cancel` and `cancel-timeout`. Each successful dialog received its own ACK and BYE. Audio continued after sibling cleanup. After cancelling two silent branches, the caller received one 408 at 32.025 s and both relays disappeared. |
| SIP-07 · `python3 -Bu scripts/cancel_window_wire.py KSIP_BINARY PROXY_WASM` | Three 183 responses did not extend the deadline. The caller received one 408 at 32.001 s. KSIP handled the ACK and late 487 without a second final. |
| SIP-09, SIP-10 · [framing](../lab/stream/README.md) and [routed streams](../lab/stream-proxy/README.md) | Ten standalone and 33 proxy checks, including split and coalesced messages, certificate refusal, verified peers, learned routes and independent mTLS legs. |
| MED-05 · [RTPengine and Asterisk](../lab/media/README.md) | NG smoke and 8/8 cases. Local 488 for both re-INVITE 2 and UPDATE 3. No rejected request or matching ACK reached Asterisk. Distinct PCMU payloads traversed all four legs before and after each failure on unchanged ports. BYE 4 received 200. One relay offer, one answer and one delete. |
| `scripts/ws_close_wire.py`, `scripts/upstream_unavailable_wire.py`, `scripts/fork_challenge_wire.py`, `lab/parking/push_outcome_wire.py`, `lab/parking/journal_capacity_wire.py` with large journal and `scripts/redirect_wire.py` | 19 WS/WSS outcomes, 32 UDP and journal checks and 15 redirect cases. |
| `KSIP_BROWSER_IMAGE=ksip:ack-85625ff sh lab/browser/run.sh all` with a freshly built Rust ws-lab component | 9/9 React/SIP.js scenarios. WS and WSS audio, mute and teardown, second leg after answer, forwarding off and on, DND, blind and attended REFER with audio and denial without an upstream INVITE. |

The Compose runs used isolated project names and capture directories,
the release image or its extracted executable, and the respective lab
components. The media result covers refusal on a confirmed UDP dialog.
Successful SDP renegotiation in that relay profile and early-dialog
UPDATE are outside this evidence.

For SIP-03, SIP-04 and SIP-07 the orchestrator also ran
`sh lab/reference/run.sh` from a fresh archive of `85625ff` using
the wrapper's default build. All 61 validator checks and both 5/5
probes passed. Both CANCEL reconstructions and the after-ringing
comparison passed. The original strict comparison and wrapper exited
1, with 3/4 matches. KSIP forwarded the 180 in 0.199 ms after early
CANCEL. Kamailio 6.0.1 suppressed it. Both sides returned 200 for
CANCEL and 487 for INVITE. The isolated diagnosis exited 0. The
comparison, inputs and acceptance threshold are unchanged.

### Private deployment on the ACK release

The orchestrator checked the test PBX was idle, verified the uploaded
image digest and saved the previous policy. Only the KSIP edge was
recreated. The startup check confirmed `ksip:ack-85625ff`, user
10001:10001, zero restarts, the unchanged policy and all 416 journal
entries. Retain `ksip:close-5d7b86d` and its matching policy for rollback.

The first private headless `Invoke-KsipCalls.ps1 -Scenario all` run
exited 1. Browser audio and both transfers passed. During push rejection
the phone reported an HTTP connection abort to the local emulator
controller's `/pushReject` operation. The aggregate audit failed, with
two SignalR error lines. The edge reported an abrupt WS termination.
The emulator reported Wi-Fi availability events around this time. These
observations do not identify a cause. Asterisk had no active calls or
channels, the edge had no restart and the journal had 422 entries.

With no service, image, policy or test changes the full retry exited 0.
The orchestrator ran `python3 -B -m unittest test_transfer_audit test_call_suite_audit`
and both [call](../scripts/call_suite_audit.py) and
[transfer](../scripts/transfer_audit.py) audits in isolated Linux Docker,
exit 0. All 36 audit tests passed. Browser audio, six Android cases,
two background disconnects, four incoming sequences, five audio and
mute checks and both transfers passed. The transfer audit verified
two REFER, five NOTIFY, two local BYE and one remote BYE transactions.
There were zero SignalR errors and no BYE 403. The phone still returned
403 to one consultation UPDATE. This is separate from the confirmed
UDP relay case. One additional abrupt WS termination was observed.
A successful repeat does not establish reliable emulator connectivity.

After the retry all 19 containers were running, the journal held 434
entries and the edge had zero restarts. Asterisk reported 235 calls
processed cumulatively, zero active calls and zero active channels.
All private code, logs and packet captures remain outside Git.

### Learned routes across transports

The [fixed proxy policy](adr/transaction.md#fixed-proxy-stream-route-sets)
now generates route sets for each leg of a dialog. Sol 6.1 implemented
checked header insertion in `aeff420`, native route handling in `d8c68be`,
the matrix in `8ac06a1` and server startup in `3b39a59`. The independent
peers in `df75f09` and `d9a356d` no longer supply a synthetic Route.
The orchestrator verified the old Alpine executable from `ksip:idle-ea2cf64`
failed the new TCP test, exit 1. Its forwarded INVITE carried only one
generic identity. The two legs required separate UDP and TCP routes.

The orchestrator reviewed the code and ran these Linux Docker gates.
A focused build during the route helper refactor exited 101 because
the call sites still had the old signature. The completed refactor
passed the focused and full runs.

| Verification | Observed result |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet` and `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 769 passed, 17 ignored on the default run. Six SIP and five transaction tests are included once. The latter exercise 36 IPv4/IPv6 route combinations, 39 invalid route lists and nine attempts to replace or downgrade flows. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with the isolated guest fixtures and the two `ksip-media` ignored profiles with live RTPengine | Exit 0. 12 isolated tests and five media tests passed. Total across the three profiles was 786 passes. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:routes-3b39a59 .` | Exit 0. Alpine 10001:10001, 40,518,933 bytes. Image ID `sha256:8b9e64cef423dc79c513b923251c090286f87fe55d66c606ad0155075f21b356`. |
| [Stream proxy](../lab/stream-proxy/README.md) Compose sequence with the extracted release binary in an isolated target volume | Exit 0. 33 checks including TCP and TLS to UDP, UDP to TCP and TLS, and two distinct mTLS legs. Reverse BYE and ACK used the received route sets. Both replacement connection attempts exercised the stale-flow guard. |
| [SIPp and Asterisk](../lab/asterisk/README.md) Compose sequence with release image and independent outputs | Exit 0. Seven checks per configured PBX, including answer, busy, CANCEL, PCMU echo and upstream selection. |
| [Mixed transport Asterisk](../lab/stream-asterisk/README.md) Compose sequence with release image, `artifacts/proxy.wasm` and isolated captures | Exit 0. Seven checks, including four real calls, validated signaling captures and no orphan channels. |
| `scripts/ws_close_wire.py`, `scripts/upstream_unavailable_wire.py`, `scripts/fork_challenge_wire.py`, `lab/parking/push_outcome_wire.py`, `lab/parking/journal_capacity_wire.py` with large journal and `scripts/redirect_wire.py` with the opt-in guest | Exit 0. 19 WS/WSS outcomes, 32 UDP and journal cases, 15 redirect cases. |

The [Asterisk fixture](../lab/stream-asterisk/README.md) in `6984b9f`
first tried to replace a still-reserved TCP connection between calls,
exit 1. The next setup attempted to mount TLS configuration under a
read-only volume, exit 1. The corrected fixture stages configuration
during initialization and keeps one persistent stream per transport,
using separate KSIP instances for the two trusted endpoint leases.
The same Asterisk 20.22.0 instance answered all four calls with
Contact rewriting disabled. Each call had one logical INVITE branch,
one matched ACK, three distinct echoed PCMU payloads and a complete
BYE transaction. Asterisk sent BYE after 8.019 seconds on TCP and
8.032 seconds on mTLS. The caller initiated the other two hangups.
Capture inspection found no unconsumed local Route. Asterisk reported
four calls processed and zero active calls or channels.

This lab uses direct media and sequential calls. Arbitrary proxy
chains, transport migration, new connections to outbound-only route
identities and general URI equivalence remain outside its evidence.
The private deployment and strict early-CANCEL replay are
unchanged. The 32-group score does not increase for additional
checks inside already accepted groups.

### Reliable proxy flow deadlines

Sol 6.1 delivered the ingress and polling fix in `dc00145`, outbound
startup and retries in `220b72c`, tests in `a65fc48` and wire probes
in `485667e`, `40dc972`, `2ceb907` and `ea2cf64`. The orchestrator
reviewed these commits and integrated the [runner](../lab/stream-proxy/README.md)
in `0e10ebb`. On the previous Alpine executable from `ksip:close-5d7b86d`,
both TCP and mutual TLS passed immediate BYE but reached EOF after ACK
before delayed BYE, exit 1. CRLF-only admission exceeded six seconds on
TCP, exit 1.

| Orchestrator verification in Linux Docker | Result |
|---|---|
| Forge v0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet`, `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 758 passed, 17 ignored. Focused `-p ksip-transport --test idle_timeout --test outbound_idle` passed 11 and six tests respectively, included once in the total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:idle-ea2cf64 .` | Exit 0. Non-root Alpine 10001:10001, 40,505,451 bytes. Image ID `sha256:d3d1be68794fdfa7a0b9478cbaab13ae878678cb18b4e94593499029ee23de4b`. |
| `lab/stream-proxy/run.sh` Compose sequence with disposable volumes, once per debug and extracted release binary | Both exited 0 with 32 checks each, excluding the summary. Both release reconnects exercised closed-flow leases. The OS blocked the debug TCP reconnect. |
| `lab/stream/run.sh` Compose sequence with the Alpine image and isolated outputs | Exit 0. 10 checks including SIPp TCP and TLS, framing, malformed input, recovery, partial deadlines and certificate checks. |
| `scripts/ws_close_wire.py`, `scripts/upstream_unavailable_wire.py`, `scripts/fork_challenge_wire.py`, `lab/parking/push_outcome_wire.py`, `lab/parking/journal_capacity_wire.py` with large journal enabled | Exit 0. 19 WS/WSS outcomes plus 8, 7, 4 and 13 regressions respectively. Shell syntax and Python compilation passed. |

On Alpine the upstream sent BYE 6.004 seconds after ACK on TCP and
6.006 seconds on mutual TLS. Both received the matching 200 on the
original flows. CANCEL succeeded after 5.255 seconds of silent ringing
on each transport and 5.6 seconds across two verified TLS legs.
An incomplete upstream response caused closure at 5.012 seconds.
The probe saw no replay and the next request received 503. Four
inbound trickle cases closed between 5.005 and 5.016 seconds.

The wire checks cross the former five-second limit. Rust tests use
shorter intervals to check idle expiry. The configured clean idle
budget is 300 seconds. This profile uses a fixed trusted peer and
explicit synthetic Route. General mixed-transport route sets and
closed-dialog recovery remain open. The private deployment
and the early-CANCEL reference comparison are unchanged.

### WebSocket close replies and transfer evidence

Sol traced a missing WebSocket Close reply to the listener dropping
the socket while tungstenite still had the reply queued. The previous
Alpine release failed the process check on the first missing reply,
exit 1. Before the fix the focused Forge test exited 101, with
3/5 passing. The WS client saw a reset and the verified WSS client
reported an unexpected EOF. These are transport regressions reproduced
on loopback. The earlier mobile interruption has no matching capture
to establish that it shared this cause.

The listener owner added counters in `3152670` and a bounded reply
flush in `cf9f2f1`. The access owner added independent aggregate reporting
in `9cefdc4`. The browser bridge owner fixed both directions in
`5d7b86d`. See [close handling and counter meanings](adr/upstream-access.md#websocket-termination).
Neither the SIP decision API nor the routing component ABI changed.

| Orchestrator verification on Linux Docker | Result |
|---|---|
| Forge 0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet` and `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. All 741 ordinary tests passed, including the five socket regressions from `8711078` and both bridge tests. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with the isolated component fixtures | Exit 0. All 12 passed, including the 22-second ringing connection, generation pinning, registration races, drain and durable restart. |
| Multistage `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:close-5d7b86d .` and `python3 -Bu scripts/ws_close_wire.py KSIP_BINARY ACCESS_WASM` | Exit 0. The non-root Alpine release passed 10 WS and nine verified WSS outcomes in each of three process runs. Tested exact Close replies, hostile input redaction, local framing rejects, EOF and shutdown. |
| Isolated typed reload, late fork, upstream failure, challenge selection, push and journal wire drivers | Exit 0. Four pinned resume, six reload and ten late-fork scenarios passed, plus all 32 upstream, challenge, push and journal checks. |
| Clean archive, fresh Forge-built `ws-lab` guest, `KSIP_BROWSER_IMAGE=ksip:close-5d7b86d sh lab/browser/run.sh all` | Exit 0. React/SIP.js passed 9/9 with Asterisk. WS and verified WSS registration, audio, mute, teardown, answer before second leg, forwarding off/on, DND, blind and attended transfer, and denied relay all passed. No denied INVITE reached the upstream. |
| [Chromium and RTPengine](../lab/media-browser/README.md) Compose gate on the same release | Exit 0. ICE, DTLS and SRTP were established. The browser sent and received 63 packets and decoded 9,840 samples. The synthetic endpoint decoded 60 packets. BYE/200 and relay cleanup passed. This uses a fixed test ingress, separate from the Asterisk suite. |

The transfer evidence owner added `scripts/transfer_audit.py` in
`a6dd081` and covered remote-first attended teardown in `100e7e4`.
The first Docker run mounted a read-only filesystem without scratch
space and two CLI fixtures could not create temporary files. With an
isolated writable tmpfs, `python3 -B -m unittest test_transfer_audit test_call_suite_audit`
passed all 36 checks. The earlier failed mobile log contained two successful
transfer sequences with one peer-initiated BYE and a later push error.
The transfer audit recognized both sequences while rejecting the failed
run with exit 2. It checks method, direction, CSeq and order. It cannot
recover dialog IDs, hold SDP or NOTIFY bodies from this log format.

The orchestrator verified the archive checksum, the old and new image IDs
and idle Asterisk before rolling the private edge alone. The running lab
image ID is `sha256:b6713042252662bf2cd417fcf590362c67147b31a4663afb2c8234b423a8193b`.
The current and rollback policies matched. All 404 journal entries present
before the switch were retained. The previous release is
`ksip:redirect-5eba49a`.

The existing private PowerShell runner used the headless Android emulator
and the remote Docker backend. It exited 0 on the first run. The separate
`call_suite_audit.py` and `transfer_audit.py` checks ran with read-only
input inside network-isolated Docker and both exited 0. Browser audio,
all six mobile scenarios, both background disconnects, four complete
incoming sequences and five audio and mute checks passed. The transfer
audit matched two incoming calls, two outgoing INVITE sequences, two
REFER/202 pairs, five NOTIFY/200 pairs and three local BYE/200 pairs.
The phone returned 403 to one UPDATE and one crossed BYE. Neither counted
as a successful teardown. There were zero SignalR errors. Afterward all
19 containers were running, the edge had zero restarts, the journal had
416 entries, and Asterisk had zero active calls and channels.

The edge reported six successful WS upgrades, three normal peer closures,
two other peer Close events and one abrupt read termination. No local
protocol, capacity or invalid SIP exits were counted. A post-run clock
check put the VPS roughly 4.5 to 7.7 seconds behind the runner and the
emulator within 0.2 seconds of the runner. Assuming similar offsets during
the call, the abrupt counter was published after the last logged BYE/200.
Coalescing and the absence of per-flow identifiers prevent assigning an
exact disconnect time or endpoint. The previous mobile failure remains
unresolved. The SIP replay exception was approved separately.

### Bounded redirection and SIP replay

The orchestrator reviewed the [redirect decision](adr/transaction.md#one-authorized-redirect)
and built `ksip:redirect-5eba49a` with the browser-edge feature using
the root multistage Dockerfile. The Alpine image ran as 10001:10001.
The SIP, policy and transaction owners supplied `d018ad6`, `0798ece`
and `d9aac52`. Integration in `5eba49a` matched the media check to
the transaction and connected media answer completions. The initial
compile exited 101 on three missed call sites. An early test incorrectly
expected an upstream send without a reserved alternate. Sol split out the
four admission and timeout cases in `f709c2b`. The first process run
also exposed a missing assertion for the cached 100 on a duplicate INVITE.
The caller now consumes and verifies that exact response.

| Orchestrator check in Linux Docker | Result |
|---|---|
| Forge 0.2.2 `fmt --all -- --check`, `clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `test --offline --locked --workspace --all-features --quiet` and `build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0. 724 workspace tests passed, including 11 redirect transaction and three media cases. The separate focused rerun of those three is excluded from the total. |
| Isolated real-component Forge tests for ksip and ksip-ws-edge, plus the two RTPengine Compose profiles | Exit 0. 11 isolated and five RTPengine tests passed. Total Rust workspace and integration executions 740. The real media tests cover the existing relay and fork profiles. Redirection media staging uses a controlled completion. |
| Rust proxy-lab and C# proxy guests from `22aa139`, including `proxy_conformance` in `82e457e` | Exit 0. Four Rust SDK tests, Wasm validation, locked .NET build, native C# checks, WASI virtualization and both Wasmtime invocations passed. The C# clock profile remains explicit. |
| [Wire and SIPp commands](../lab/faults/README.md), `scripts/redirect_wire.py` and the separate reliable transport Compose lab | Exit 0. The previous release rejected the new configuration on startup, exit 1. Both current guests passed 15 redirect scenarios each, including denial without opt-in. The fork lab passed 9/9 including SIPp user 112. All 23 stream checks and 32 existing UDP and journal checks passed. |
| `lab/parking/late_fork_wire.py` and `lab/parking/typed_wire.py` | Exit 0. Ten late-fork and six reload cases passed, including pinned old approvals and cancellation of a pending sibling. |
| TinyGo guest from `8fe8a21`, `sh sdks/go/build.sh` in the Go SDK image, and Forge runtime programs `proxy_conformance`, `production_conformance` and `conformance --phase2` | Exit 0. Both Go test profiles and all three component validations passed. The opt-in Go proxy passed all 15 redirect cases, 15 unavailable and challenge cases and 9/9 Compose checks. The non-proxy guests retained their local replies and test isolation. |

Sol implemented the [after-ringing replay](../lab/reference/README.md)
in `128eb1d` and the independent early-CANCEL diagnosis in `a02b90e`.
The orchestrator corrected the reference load order and project naming
in `5adc3ee`. The after-ringing caller must actually receive the matching
180 before it cancels. Both captures must show 180, CANCEL 200 and INVITE
487 with matching inputs, branches and ACKs. The original early-CANCEL
comparison remains separate. Its strict result is unchanged. No plan
exception has been applied.

The orchestrator ran `sh lab/reference/run.sh` from fresh Git archives
in Linux Docker at `5adc3ee` and `03e2dd1`. The second included all
61 validator tests, which passed. Each probe passed 5/5 plus the new
after-ringing call. Both transaction reconstructions, the KSIP provisional
check, the new after-ringing comparison and the narrow diagnosis exited
0. Both upstream captures reported zero kernel drops. The reference
startup error disappeared. The after-ringing 180 forwarding times in
the second run were 0.310 ms on Kamailio and 0.295 ms on KSIP. The
early-CANCEL 180 took 0.505 ms on KSIP. The original comparator and
wrapper each exited 1, with three of four original traces matching.
Kamailio sent the pending downstream CANCEL on receipt of the 180
without forwarding it. KSIP forwarded that provisional before the INVITE
final in accordance with [RFC 3261 section 16.7, step 5](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7).
Both callers received 200 for CANCEL and 487 for INVITE. The project
owner subsequently [approved this precise difference](adr/early-cancel.md).

### Private deployment on the redirect release

The orchestrator verified the transferred image digest and idle Asterisk
before replacing only the private lab edge. The rollback image is
`ksip:unavailable-9cbde41`. The existing policy and its backup matched.
All 386 pre-existing journal entries survived the switch. No redirect
grant was enabled on the private access profile.

The first headless run exited 1 after browser audio, both transfers,
two matched REFER/202 exchanges and three audio and mute checks passed.
The first push-reject case reached one INVITE, 100 and 180. The mobile
log recorded WebSocket code 1002 and an HTTP abort about 20 seconds after
ringing. There was no outgoing 486. The edge logged a closed flow and
had zero restarts. Asterisk returned to zero active channels and calls.
The independent Docker audit rejected the log with exit 2.

Sol traced the secondary exception in the ignored client copy to
`UA.stop()` calling asynchronous session termination after the transport
had already disposed of the INVITE transaction. The connection failure
preceded the attempted rejection. These observations do not identify
which endpoint caused the disconnect. The source private checkout and
the mobile client were left unchanged.

The orchestrator confirmed the runner had stopped and Asterisk was idle,
then repeated the unchanged headless suite once. The runner and the
Docker `scripts/call_suite_audit.py` audit exited 0. Browser audio and
all six Android cases passed, including both REFER/202 matches, two
background disconnects, four complete incoming sequences and five
bidirectional audio and mute checks. The retry recorded no SignalR
error lines. The phone returned 403 on one crossed BYE during transfer.
The original failure remains recorded. All 19 lab containers were
running, the edge had zero restarts, the journal held 404 entries, and
Asterisk showed zero active channels and zero calls.

The Sol transport fixture `91cb697` exercised a real native WS listener
in an isolated Linux container. The orchestrator ran
`forge test --offline --locked -p ksip-ws-edge --test ringing_keepalive -- --ignored --nocapture`.
It passed on a single connection held for 22 seconds after 100 and 180,
with 12 masked Ping/Pong and CRLF exchanges, then 486, ACK and close.
This brings the Rust test count to 741 including the separate listener
test. The fixture isolates the native socket. It cannot reproduce all
conditions on the emulator, control channel or public network.

### Upstream 503 handling

The [transaction decision](adr/transaction.md#upstream-service-unavailability)
covers the P0 relay behavior and the [fault lab](../lab/faults/README.md)
has the reproduction commands. The SIP owner added a correlated local
response builder in `a54bd1f`. The transaction owner added failover and
replay handling in `a393156` and `483df00`. The engine, UDP and SIPp test
owners added `1437fdd`, `32dfd31`, `23be47e`, `1b86374` and `8ea586b`.
The orchestrator shared the existing response serializer in `d887a6e`
and fixed a late media race in `9cbde41`. A late 200 missing a delayed
offer had erased the information needed to ACK a repeated 503.
The new engine regression failed with zero ACKs before the correction
and passed with one after.

| Check run by the orchestrator in Linux Docker | Result |
|---|---|
| Old `ksip:history-6e86f04` with the new UDP and Compose probes | Both exited 1. The single destination exposed 503, Retry-After and Contact. The SIPp serial trace exposed 503 and branch-only fields after both attempts failed. |
| `forge test --offline --locked -p ksip-transaction --test upstream_unavailable` | 5/5, exit 0. An early fixture incorrectly expected a routed OPTIONS. That fixture caused the first workspace run to exit 101. An established dialog and BYE now exercise the actual non-INVITE relay path. TCP ingress did not receive timer retries. |
| Same Forge 0.2.2 format, Clippy, workspace and browser-edge build commands as the [journal release](#bounded-push-journal-recovery) | All exited 0. 708 regular tests. The five focused tests are included in that count. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:unavailable-9cbde41 .` | Exit 0. Non-root Alpine, UID and GID 10001. Docker reported 40,480,763 bytes. |
| [Compose fork suite](../lab/faults/fork-compose.yml) with this image | Exit 0, 8/8 including both SIPp UACs. The new serial scenario received one tagged 500 after separate ACKs for both 503s. No branch retry fields reached the caller. |
| Network-disabled Docker with extracted Alpine binary and validated proxy and access guests | Exit 0, eight upstream-unavailable, seven fork-challenge and seventeen push and journal cases passed. |
| [SIPp reference lab](../lab/reference/README.md) | 23/23 validator fixtures and 5/5 probes per side. The first candidate launch used an invalid image tag. The corrected launch used the exact local image with pulls disabled. Both CANCEL checks and the provisional gate passed. Maximum observed 180 delay was 0.254 ms. Strict comparison exited 1, 3/4 traces matched. KSIP forwarded the intervening 180 while the pinned Kamailio suppressed it. |

The stream owner added `bb0d437` for [TCP and mTLS ingress](../lab/stream-proxy/README.md).
The earlier binary failed on TCP and exposed the 503 with its private
marker and Retry-After. The orchestrator ran the Compose sequence from
`lab/stream-proxy/run.sh` using a dedicated disposable target volume
holding the extracted release binary. All 23 probe assertions passed,
exit 0. Both ingress transports returned 500 on the same connection and
sent no additional response while the caller held its ACK for 800 ms.
The disconnect, certificate mismatch and separate mTLS leg cases passed.
Compose removed the lab network and certificate volumes.

The isolated Forge command and RTPengine checks listed under the
[journal release](#bounded-push-journal-recovery) also exited 0.
Eleven isolated tests and five real relay and media tests passed for
724 Rust test executions across these suites. The isolated owner
reported zero in all nine resource counters after churn.

The orchestrator checked the image digest and idle Asterisk, preserved
`ksip:history-6e86f04` and the matching policy, and recreated only
the private edge. All 363 existing journal IDs reopened at the same limit.
The attended-transfer trace shows the handset sending a 403 to an
UPDATE between 180 and 200 on the consultation leg. It sent another
403 to an incoming BYE after initiating two local BYEs. Both outgoing
BYEs received 200. The private mobile SIP session source matched the
original file by SHA-256. Its UPDATE handler accepts confirmed sessions
only. Its BYE handler accepts confirmed or incoming INVITE sessions.
Both have a 403 fallback. The observed order is consistent with those
guards, though the capture does not prove the precise internal state.
No mobile changes or proxy-generated successes were used to mask them.

The first `Invoke-KsipCalls.ps1 -Scenario all` exited 1. Browser audio,
both transfers and push rejection passed. The push acceptance case
logged Android background disconnection followed by INVITE, 100 and
180. The emulator's HTTP connection to the local `/pushAccept` controller
aborted before an answer. The log includes two SignalR connection
failures during reconnection. The chat server had completed the topic
subscription. No edge restart or panic was observed, all 19 services
were running and Asterisk had zero active channels or calls. The cause
of the HTTP interruption remains unresolved.

The audit test owner added synthetic call order cases in `644d43e`.
The orchestrator added matching validation in `e8df407` and included
explicit SignalR connection failures. The Linux Docker command
`python3 -B scripts/test_call_suite_audit.py -v` passed 6/6. The
interrupted run returned audit exit 2 with three of six complete cases.
The earlier clean run still returned 0, and the older run with 69
SignalR errors still returned 2.

After checking idle Asterisk and that the previous controller had
exited, the unchanged full suite ran again on the same binary and guest.
The runner and independent Docker audit both exited 0. Browser audio,
6/6 headless Android cases, 4/4 incoming sequences, both background
disconnect checks, both REFER/202 matches and all five audio and mute
checks passed. The retry had zero SignalR error lines. The early UPDATE
and crossed BYE still each received one 403. The edge and chat service
reported zero restarts, all 19 containers were running and Asterisk
finished with no active calls or channels. This retry does not establish
the reliability of the emulator control channel. Group scores are unchanged.

### Mobile call evidence and SignalR recovery

The call runner can exit 0 even when the Android client repeatedly
loses its real-time chat connection. The [aggregate audit](../scripts/call_suite_audit.py)
checks the captured UTF-8 output of a full private run. It requires
browser audio, six distinct start and pass pairs, five role-specific
audio and mute checks, two matching REFER and 202 sequences, the final
success marker and no explicit failures or SignalR errors, including
the client's connection failure message. Both push cases must show
background disconnection before dialing. In each incoming case the lab
checks INVITE, 100, 180, the expected 200 or 486 and ACK in order with
a matching sequence number. Accepted calls must then show the caller
audio and mute check and a BYE with matching 200. This is specific to
the synthetic client's markers and one incoming call per case. It is
not a general SIP parser. UPDATE and BYE 403 counts are reported separately
because crossed requests require inspection of both directions.
The audit cannot establish provider delivery or inspect media itself.

Run the private launcher with `-Scenario all` and preserve its exit code.
Keep the log outside version control. From a Linux Docker host set
`CALL_LOG` to the absolute log path and run the following from the repo.

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  -v "$PWD/scripts:/scripts:ro" -v "$CALL_LOG:/calls.log:ro" \
  ksip-dev:0.2.2 python3 -B /scripts/call_suite_audit.py /calls.log
```

Require both exits to be 0. Audit exit 1 indicates bad invocation or
unreadable input. Exit 2 indicates a failed or incomplete check. The
audit prints aggregate counts only. Each line is limited to 65,536
characters. It tracks one pending REFER sequence per transfer.

The orchestrator traced the repeated duplicate dictionary key to the
chat server's nested exception logger. A temporary diagnostic image
recorded exception types and status categories during a separate
foreground decline case. That case passed while Firebase topic
subscription raised an OAuth `TokenResponseException`. The lab's chat
and call push services used different keys for the same project and
service account. The chat service now mounts the working lab credential
read-only. The orchestrator saved its previous configuration, restored
the original chat image, removed the diagnostic image and updated only
the ignored private preparation files. No call assertions changed.
The application logger can still mask other exceptions.

The audit owner implemented `3a5eaa8`. Real captures exposed a color
escape immediately before the SIP marker, which the initial parser
missed. The orchestrator added colored input coverage and correlated
counts in `47fe808`. In Linux Docker, `python3 -B scripts/test_call_suite_audit.py -v`
passed 5/5. The two private full runs used `ksip:history-6e86f04`
and the same policy, emulator and `Invoke-KsipCalls.ps1 -Scenario all`.

| Evidence | Before chat mount change | After chat mount change |
|---|---:|---:|
| Runner exit / separate audit exit | 0 / 2 | 0 / 0 |
| Browser audio / Android cases | 1/1 and 6/6 | 1/1 and 6/6 |
| Bidirectional audio and mute / matching REFER and 202 | 5/5 and 2/2 | 5/5 and 2/2 |
| SignalR error lines | 69 | 0 |
| Outbound 403 to UPDATE / BYE | 1 / 1 | 0 / 0 |

The restored chat image logged a completed topic subscription and a
successful connection with no duplicate key errors. Both services had
zero restarts. All 19 lab containers were running. Asterisk was idle
with zero calls and channels. The journal contained 363 records. One
run without crossed-request errors does not establish that the earlier
phone behavior is fixed. This corrects the lab configuration without
changing the replacement scores.

### Bounded push journal recovery

The previous image rejected the new setting at startup (exit 1).
The configuration owner added the bounded opt-in limit in `78284b9`,
the journal owner added streaming recovery and the ordered index in
`b735d63` and `9cd1863`, the wire owner added the capacity fixture in
`725022e` and the audit owner added configurable checks in `0b3311d`.
The orchestrator integrated the owner, byte accounting and pressure
reports in `6e86f04`, then completed the auditor and wire gates in
`1bd0466` and `454d46b`. The [runbook](push-journal.md) covers upgrades,
downgrades and the unresolved need for safe ID retirement.

| Linux Docker check run by the orchestrator | Evidence |
|---|---|
| Forge 0.2.2 in `ksip-dev:0.2.2` with the locked dependency cache | `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet` and `forge build --offline --locked -p ksip --bin ksip --features browser-edge` exited 0. 699 regular tests passed. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with the existing isolated component fixtures | Exit 0, 11 passed, including process races and recovery after churn. All nine resource counters drained. |
| `forge test --offline --locked -p ksip-media` with `--lib` and `--test rtp_flow`, each with `-- --ignored --test-threads=1 --nocapture` on its RTPengine network | Exit 0, two relay and three flow tests passed. 715 Rust test executions in total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:history-6e86f04 .` | Exit 0. Alpine, 40,472,195 bytes reported by Docker, user and group 10001. The following wire checks used the binary extracted from this image. |
| [Parking gates](../lab/parking/README.md) with the access component in network-disabled Docker | Exit 0, nine default push cases and eight extended cases with `KSIP_TEST_LARGE_JOURNAL=1`. Two earlier test assertions failed because the console groups thousands and the fresh-call helper also registers the returning device. The corrected checks verify both details. |
| Maximum capacity and offline audit | The process recovered 1,048,574 IDs, admitted a registration and reached 73,068 KiB peak RSS in this fixture. Audit exit 2 confirmed one slot left. Reopening at 4,096 failed without a byte change. A smaller file with 4,097 IDs also refused downgrade. `python3 -B lab/parking/test_journal_audit.py -v` passed 10/10. |
| Other wire checks | `late_fork_wire.py`, `typed_wire.py` and `fork_challenge_wire.py` exited 0, including ten late forks, four pinned resumes, six reload scenarios and seven challenge cases. |

The orchestrator verified the transferred image digest and zero active
channels before recreating only the lab edge. The same Wasm policy and
all 338 reservations (23,546 bytes) reopened at a limit of 65,536. The
old configuration, matching policy and `ksip:challenge-98ca22e` were kept.
The larger limit postpones exhaustion. It provides no evidence of actual
provider delivery and does not migrate live connections or parked calls.

The unchanged private `Invoke-KsipCalls.ps1 -Scenario all` exited 0.
Browser audio and 6/6 headless Android cases passed, including both
transfers, foreground and push acceptance and rejection, and 5/5
bidirectional audio and mute checks. Both REFERs got 202. During
attended transfer the phone rejected an early UPDATE and a crossed BYE
with 403. Both outgoing BYEs received 200. There were 69 client log
lines matching SignalR errors. All 19 lab containers were running, the
edge reported zero restarts and no logged panic, and Asterisk finished
with zero active calls and channels. The journal grew to 350 records.
The previous strict comparison is still 3/4. No group score changed.

### Forked authentication challenges

The [transaction decision](adr/transaction.md#forked-authentication-challenges)
covers native response selection and challenge aggregation under P0.
The parser owner added `0b5e648`. The engine test owner added `f9d0f5b`.
The wire owner added `bfc02f7` and `d6cd135`. The orchestrator reviewed
sizes, integrated the group cache and added real peer and SIPp checks in
`ef18d56`, `98ca22e`, `6491b2b` and `c26b73d`. No WIT or policy changes.

| Orchestrator verification in Linux Docker, 0xtlt Forge v0.2.2 | Result |
|---|---|
| `forge test --locked --offline -p ksip-transaction --lib fork_challenge_tests` against an archive of `a6cd2c2` with the new engine tests | Exit 101, all three regressions failed. Both the wire test and the new SIPp caller exited 1 on the old Alpine release with the proxy challenge missing. |
| `forge test --offline --locked -p ksip-transaction -p ksip-sip --lib challenge` | An initial build after the archive test picked up a stale parser artifact and exited 101. Recompiling both crate roots passed all six focused tests. They overlap the ordinary test count. |
| `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet`, `forge build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0, 693 ordinary tests. The ignored WS and access suite and the two RTPengine commands below passed 11, 2 and 3 tests respectively. Total 709 executions. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:challenge-98ca22e .` | Exit 0. Non-root user 10001:10001, 40,467,802 bytes. Image `sha256:68b86ae8cd09bf0e50c9cad50b08b29d7731f0b65454bc3e0d142c841d826369`. |
| [Two-peer wire check](../lab/faults/README.md#forked-challenge-wire-checks) with the extracted Alpine binary and Rust proxy guest | Exit 0, 7/7, including a read-only Docker run. Checked both response orders, 407 over 404, redirect and global refusal priority, repeated fields, byte overflow, ACKs and exact replay. |
| [Fork Compose suite](../lab/faults/fork-compose.yml) with the new image and pinned probe | Exit 0, 7/7. SIPp received 401 with both exact challenges, sent ACK and reported one successful call. Both peers received their own matching ACK. The first scenario draft exited 1 because SIPp interpreted a numeric XML entity literally. Header-specific checks plus exact message-trace assertions passed. |
| Existing wire suites with this binary and the access policy | Exit 0, 10 live forks, 10 late forks and 9 push cases. The UDP cancellation deadline script observed one 408 at 32.009 s, then ACK and late 487. |
| [SIPp differential](../lab/reference/README.md) | Validator fixtures 23/23, Kamailio 6.0.1 and KSIP probes 5/5 each. CANCEL reconstruction and the provisional check passed with a 0.224 ms maximum relay delay. The strict comparison exited 1. Only KSIP relayed the 180 between CANCEL 200 and INVITE 487, leaving 3/4 matches. |

The orchestrator verified idle Asterisk, switched only the private edge and
preserved `ksip:slots-d508e2b` and the identical policy for rollback.
The unchanged private `Invoke-KsipCalls.ps1 -Scenario all` exited 0.
Browser audio, all six headless Android cases and five bidirectional
audio and mute checks passed. Both REFERs got 202. During attended
transfer the client answered an early UPDATE with 403. Incoming and
outgoing BYEs both received 200. There were 75 log lines matching
SignalR errors. All 19 lab containers were running. The edge had zero
restarts and no panic logged. Asterisk ended with zero calls and channels.

This change does not attempt full redirect aggregation, automatic
credential retries across destinations or a change to early CANCEL.
The existing named lab group scores are unchanged.

### Cancellation capacity and offline audit

At one free journal entry the previous image accepted a wake but had no
room to record cancellation. The new test exited 1 with an unexpected
480 on `4e05a8b`. The wire owner added `53f755d` and the orchestrator
seeded the synthetic journal in `461ea80`. The journal owner protected
matching cancellation IDs in `6d8f3cd`. The orchestrator released unused
holds on definitive non-send in `d508e2b`. No persisted ID is removed.
The operations owner added the [audit](../scripts/push_journal_audit.py)
in `fa8cd1e`. The orchestrator added checks and the
[operator procedure](push-journal.md) in `c880df5`.

| Orchestrator verification in Linux Docker, 0xtlt Forge v0.2.2 | Result |
|---|---|
| Same format, strict Clippy, workspace test and browser-edge build commands as the push handling release below | Exit 0, 687 ordinary tests including the new capacity, interleaving, duplicate, restart and non-send cases. The focused push run passed 33/33 and overlaps this count. |
| Same ignored access and WS fixtures, plus both RTPengine test commands | I first ran the access checks with bridge networking. Two fixtures refused to start and Forge exited 101. With `--network none` all 11 passed, including the 12-call churn check with nine settled counters. RTPengine passed 2/2 and 3/3 on its isolated networks. Total 703 Rust test executions. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:slots-d508e2b .` | Exit 0. Alpine user 10001:10001, 40,461,239 bytes, `sha256:8e17ad6316829013f07f1c337edfaa3fa0c14bd898dea3163aad1fa489b69939`. |
| [Gateway outcomes](../lab/parking/push_outcome_wire.py) on the extracted binary with the access and typed live components | Exit 0, 9/9 per guest. With one record left the caller received a replayable 503 and the gateway saw no call events. With two records left the caller got 180 then 480 and the last two entries matched the wake and cancellation. With three records left a competing wake received 503 after a lost reply on the first call. Its original caller could still cancel. The real Rust lock check passed. |
| `python3 -B lab/parking/test_journal_audit.py -v` and `sh -n lab/parking/run-reload.sh` | Exit 0, six tests. The non-root read-only Docker command also reported 4,095 free records on a one-entry synthetic volume. |
| Device, live fork, late fork and typed wire tests plus access, topology and parking scripts | Exit 0, 10, 10, 10 and 16 checks plus 23, 24 and 13 scenarios respectively. |
| `KSIP_SERVICES_IMAGE=ksip:slots-d508e2b sh lab/services/run.sh` | Exit 0, 12/12. REST and both SQL adapters passed allow and denial. Database write denial, outage and recovery passed. |
| [Reference comparison](../lab/reference/README.md) | Both probes, transaction reconstruction and provisional checks exited 0. Maximum 180 relay delay was 0.228 ms. Strict comparison exited 1 with the same early-CANCEL 180 difference, 3/4 traces matching. |

After checking that Asterisk was idle, the orchestrator switched only
the private edge to `ksip:slots-d508e2b`. The active and rollback policy
hashes matched the previous release below. Keep `ksip:wake-4e05a8b`.
The first private `Invoke-KsipCalls.ps1 -Scenario all` exited 1.
Browser audio, unattended and attended transfer and push rejection
passed, with both REFERs accepted. During push acceptance the phone
logged a background disconnect, a new INVITE, 100, 180 and native call
presentation. Its local emulator-to-host HTTP request to `/pushAccept`
aborted before answer. A secondary SIP rejection failed while the
client reconnected. The test stopped before both foreground cases.
The edge had zero restarts and Asterisk had zero active calls or
channels. The logs do not establish the cause of the abort.

The unchanged private suite then exited 0 on the same image and guest.
Browser audio passed. All six Android cases passed, with two background
disconnects, two REFER 202 responses and five bidirectional audio and
mute checks. The push acceptance case progressed through INVITE, 100,
180, 200, ACK, BYE and 200. During attended transfer both BYEs received
200 and the app logged no BYE or UPDATE 403 on this run. There were
77 lines matching SignalR errors. The edge finished with zero restarts
and no panic logged. All 19 lab containers were running. Asterisk showed
zero calls and channels. The successful run does not explain the earlier
control abort or establish push reliability.

This reservation protects against journal record exhaustion. It cannot
guarantee queue availability, successful disk writes, gateway delivery
or provider reconciliation. No automated journal retirement is enabled.
The lab scores remain unchanged.

### Push outcomes after ringing

The previous release kept ringing until the parking deadline when
the gateway explicitly accepted a push for zero devices. The new wire
case exited 1 on `ecb7735` waiting for 480. The transaction owner and
orchestrator added cached failure finals in `0958a11`. The orchestrator
connected the pending wake, transaction revision and cancellation
handling in `4e05a8b`. The wire owner added `7c84be4` and `be3248f`.
The orchestrator added a failing journal writer and process restart
in `83fab57` and `b4e6939`. See the [outcome contract](adr/upstream-access.md#push-results-while-a-phone-is-offline).

| Orchestrator verification in Linux Docker, 0xtlt Forge v0.2.2 | Result |
|---|---|
| `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet`, `forge build --offline --locked -p ksip --bin ksip --features browser-edge` | Exit 0, 681 regular tests. An initial unit test tried comparing actions without equality support. It now compares the endpoint and encoded reply. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with the paired guests, plus the two RTPengine commands below | Exit 0, 11 access and WebSocket fixtures and 5 real relay tests, 697 Rust test executions overall. Nine deferred owner counters settled at zero. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:wake-4e05a8b .` | Exit 0, non-root Alpine 10001:10001, 40,456,743 bytes, `sha256:c7f2ca227507927fb2d0f51610180edd5b9aa5073d8eb3b039c46795b18827bc`. |
| `python3 -Bu lab/parking/push_outcome_wire.py KSIP_BINARY COMPONENT` on the extracted release with networking disabled | Exit 0, 6/6 each with the access and typed live guests. Zero targets returned 480. Lost reply allowed a phone to finish the call. CANCEL and an established branch beat delayed zero-target replies. A Linux file limit caused 503 with no gateway send. After SIGKILL and a fresh binding, replay of the old INVITE gave 503 and no second push. A new call reached the gateway. |
| [Parking scripts](../lab/parking/README.md) and access, topology and parking probes | Exit 0. Ten device, ten live fork, ten late fork and sixteen typed checks. The legacy reload suite passed 6/6 again after adding crash support. Access, topology and parking passed 23, 24 and 13 cases. |
| `KSIP_SERVICES_IMAGE=ksip:wake-4e05a8b sh lab/services/run.sh` | Exit 0, twelve probe checks including REST and read-only PostgreSQL and MariaDB. Writes were denied. Database outages returned 503. Recovery passed. |
| [SIPp reference lab](../lab/reference/README.md) | Validator fixtures 23/23, both probes 5/5 and both CANCEL reconstruction checks exited 0. Provisional forwarding passed at 0.290 ms maximum delay. Strict comparison exited 1, 3/4 matches. Only KSIP relayed the 180 between CANCEL 200 and INVITE 487. The [transaction decision](adr/transaction.md#downstream-cancellation-lifetime) still applies. |

The orchestrator checked idle Asterisk before switching the private edge.
Keep `ksip:eligible-ecb7735` for rollback. The deployed and rollback
policy SHA-256 was `9d1a1a8c1e59a5c04d49aa7e9fd4ab127064dbb6337137403e202b4db41517ad`.
The ignored private `Invoke-KsipCalls.ps1 -Scenario all` exited 0.
Browser audio, both transfers, push accept and reject, foreground accept
and reject and five bidirectional audio and mute checks passed. Both
REFERs received 202. During attended transfer the phone rejected an UPDATE
and a crossed BYE with 403. Its two outgoing BYEs received 200. There
were 71 lines matching SignalR errors. Asterisk ended with zero calls
and channels. The edge ran the expected image with zero restarts.

A durable reservation prevents repeat dispatch. It does not restore the
transaction after process loss or prove provider delivery. Provider
reconciliation, safe journal retention and cross-host mobile flow delivery
remain open. This evidence does not change the named lab group scores.

### Live phones and registration preferences

The [live authorization contract](adr/upstream-access.md#two-phones-already-registered)
is opt-in. The orchestrator added the WIT in `d2b049c`. The runtime and
policy owners added `505daa6`, `bfa7e7a` and `877f0d3`. The transaction
and access owners added `453bce8` and `215f7f3`. The orchestrator integrated
the PBX headers, selection, sibling cancellation, timers and held-decision
tests through `45b7cf4`. The wire owner added `726bbf1`. The orchestrator
added Wasmtime and reload checks in `2eb42b3` and `c628ad4`.

| Orchestrator verification in Linux Docker with 0xtlt Forge v0.2.2 | Result |
|---|---|
| `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet` | Exit 0. 674 ordinary tests passed on the live-fork release and 677 on the preference release and after the drain fixture. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with component and race paths, before the separate drain test | Exit 0 on each release, ten tests including 18 instrumented cases. With approval held, CANCEL produced 487, refresh, disconnect and a third phone produced 480, and expiry produced 503. No live branch or push escaped. |
| `forge test --offline --locked -p ksip-media` with `--lib` and `--test rtp_flow`, each with `-- --ignored --test-threads=1 --nocapture` | Exit 0 for both releases, 2 and 3 tests against isolated RTPengine instances. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:live-45b7cf4 .` | Exit 0. Alpine user 10001, image `sha256:4849b5bb19d14ae509ae21a3970f0fcdc5c8f9bab256269d93e556213fa50cc1`. |
| `failure_conformance --live-fork DIR`, `--access-deferred COMPONENT` and the ignored live policy worker check | Exit 0. Actual guest traps, denial, recovery, missing exports and two access components checked. Eighteen SDK fixture components built. |
| [Parking wire checks](../lab/parking/README.md) with extracted Alpine binary, network disabled | Exit 0. Eight live cases with each of two builds, ten late cases each with late-only, live and access policies, six device cases, sixteen typed checks and twelve churn calls. An initial reload run used a late-only replacement for a live guest and exited 1. The compatible pair passed. The separate signed downgrade check still requires rejection. |
| `KSIP_SERVICES_IMAGE=ksip:live-45b7cf4 sh lab/services/run.sh` | Exit 0. REST, PostgreSQL and MariaDB allow and deny, write denial, 503 during database outages, restart recovery and all twelve assertions passed. |
| SIPp reference lab, Kamailio 6.0.1 and KSIP | Both probes passed 5/5 and both CANCEL reconstruction checks exited 0. The provisional check passed with a maximum 0.216 ms delay. The strict comparison exited 1, matching 3/4. Only KSIP relayed the downstream 180 between CANCEL 200 and INVITE 487. See the [transaction decision](adr/transaction.md#downstream-cancellation-lifetime). |

The orchestrator verified idle Asterisk, refreshed the private credentials
and switched only the private edge to the live image and guest
`9d1a1a8c1e59a5c04d49aa7e9fd4ab127064dbb6337137403e202b4db41517ad`.
Rollback requires `ksip:offline-baf136b` and its matching component.
The first private `Invoke-KsipCalls.ps1 -Scenario all` run exited 1.
Browser audio and five Android cases passed. Push rejection timed out
waiting for the caller. The handset received an INVITE and replied
100 and 180, then received CANCEL and sent 487. This trace does not
establish where the decline was lost. No active calls or channels
remained. Two subsequent attempts stopped before the Android scenarios,
first on the microphone permission command, then on a stalled APK install.
The package manager was unresponsive. The orchestrator restarted only
the lab emulator headlessly without wiping data. The next run passed
both transfers and recorded two 202 REFER responses. The phone sent a
403 to an early UPDATE and crossed BYE. Both outgoing BYEs got 200.
During push rejection the phone rang, the test peer HTTP call aborted
and the test reported no SIP rejection. The suite exited 1 before it
could run the remaining scenarios. Asterisk again showed zero calls
and channels. The deployed image had no restarts or logged panic.

A subsequent run with temporary control timing in the ignored peer
script exited 0. The tests still required native controls and a real
decline. The test observed both buttons at 5.862 seconds and a caller
rejection at 8.468 seconds. The phone sent 486. Browser audio and all
six Android cases passed, including two REFER 202s and five media and
mute checks. Asterisk ended idle. SignalR errors and an UPDATE 403
remained. A single passing run does not resolve the earlier intermittent
failure. The orchestrator restored the peer script and verified its hash.

#### Contact preferences and settled resource checks

The registration owner implemented `6ed2a0e`. The older Alpine release
failed to send the synthetic REGISTER upstream for both a q value and
a quoted method list. The first updated debug build still failed at
WebSocket admission. The orchestrator shared validation at ingress in
`8013b12`, enforced INVITE selection and commit checks in `1db68e1`,
and expanded the wire suite in `2fe4bee` and `13c69db`. The resource
owner added test-only counters in `0fd86f2`. The orchestrator integrated
the settlement gate in `c2bcfa5`.

* `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:prefs-2fe4bee .`
  exited 0. Image `sha256:dccf9b063bd8e6776dbf6f612e56821f5f7ee600c29422c9dc6873d06010a6e7`
  runs as 10001. The extracted release passed ten live-fork and nine
  device cases with each of two policy builds, including a tokenless
  method refresh and a decline without INVITE support. It passed ten
  late-fork cases, sixteen typed checks and twelve churn calls. The
  debug late-fork run also needed both live exports on replacement.
  All compatible commands exited 0. The production executable exposes
  no fixture counters. This image has not replaced the private edge.
* `python3 -Bu scripts/access_server_wire.py`, `topology_wire.py` and
  `parking_wire.py` with the extracted preference executable and access
  policy, Docker network disabled, exited 0 with 23, 24 and 13 passes.
* `KSIP_SERVICES_IMAGE=ksip:prefs-2fe4bee sh lab/services/run.sh`
  exited 0. All twelve assertions passed, including REST, both SQL
  adapters, write denial, outage and recovery. The reference lab reused
  the same probe, reference image and Rust guest with fresh captures.
  It passed 23 fixture checks, both 5/5 probes, both reconstructions
  and the provisional gate (0.227 ms maximum). Strict comparison still
  exited 1 with the same extra 180 in one of four traces.
* `forge test --offline --locked -p ksip --bin ksip --all-features -- --exact access_server::deferred_churn_drain --ignored --nocapture`
  with the live fixture exited 0 in 163.47 seconds. The test observed
  active waits and retained transactions before all nine counts reached
  zero after the successful BYE and fourth signed reload. It checks
  admissions, resumes, late watches, late jobs, calls, cancellation
  effects, path entries, fingerprints and distinct path generations.
  The 12-call test has no media relay. Independent RTPengine results
  do not establish leak freedom under combined media and reload load.
  The individual gates and shell syntax were checked separately.

#### No eligible mobile destination

When all connected phones excluded INVITE, the preference release
returned no SIP response in the new [device test](../lab/parking/offline_devices_wire.py).
The orchestrator added native final response retention in `ecb7735`.
The first corrected run received 480 but let it retransmit while
the harness waited on an idle socket. The harness now acknowledges the
first response before the next REGISTER. It requires the exact cached 480
after a refresh enables INVITE, no push or WS delivery for that request,
and a successful new call through ACK and BYE.

The orchestrator repeated the workspace quality commands above, exit 0
with 677 ordinary tests. `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:eligible-ecb7735 .`
exited 0. The extracted non-root Alpine binary passed 10/10 device cases
with each of two policies, 10/10 live fork cases, 10/10 late fork cases
and 16/16 typed policy checks, all exit 0. The isolated private lab
verified the archive digest, zero Asterisk channels and the matching
access policy before replacing the KSIP edge only. The deployed image
`sha256:6a03762903f7db06ced07cfd1abf0e0c6293438fcf2c38fc937299b992ac9f1e`
runs as 10001. Rollback uses `ksip:live-45b7cf4` and the unchanged
component. The multi-phone cases use synthetic WS clients. The Android
suite uses one phone.

The orchestrator reran the integration gates with `ecb7735` in Docker.

| Gate | Outcome |
|---|---|
| Ignored access and WS command above, with the live fixture | Exit 0. All 11 tests passed, including the 18 held decisions and the 12-call drain with all nine counters zero. |
| Isolated RTPengine commands above | Both exited 0 with five tests passed. Together with the workspace and ignored checks this accounts for 693 Rust test executions. |
| Extracted release in the access, topology and parking scripts | Exit 0 with 23, 24 and 13 passes. |
| `KSIP_SERVICES_IMAGE=ksip:eligible-ecb7735 sh lab/services/run.sh` | Exit 0. Both SQL adapters denied writes and returned 503 on outage. REST and database checks passed and all 12 assertions passed. |
| Reference Compose lab with unchanged SIPp fixtures and fresh captures | Fixture tests 23/23, both probes 5/5, both CANCEL reconstructions and provisional timing exited 0. Maximum delay 0.279 ms. Strict comparator exited 1 with 3/4 matches. The same provisional difference remains. |
| `forge run --locked --offline -p ksip-runtime --bin` with `conformance -- --phase2`, `production_conformance`, `conformance -- --csharp` and `proxy_conformance -- --csharp` | All four exited 0. The current Wasmtime host loaded the previously built Rust, Go and C# components. Rust and Go production fixtures denied test methods. The C# clock guest recovered from a trap and its proxy profile passed five targets and six replies. No new Go or C# SDK build or production approval is implied. |

The private `Invoke-KsipCalls.ps1 -Scenario all` run used the restored
peer script and headless emulator. It exited 0. Browser audio, six
Android cases and five bidirectional decoded audio and mute checks
passed. Push and foreground rejection sent 486. Both REFERs got 202.
The consultation INVITE followed the hold 200 and ACK. The phone
returned 403 to an early UPDATE and a crossed BYE. Its two outgoing
BYEs received 200. SignalR errors persisted. Asterisk reported zero
active calls and channels, 19 lab containers were running, and the
edge had no restart or logged panic. The image and guest digests matched.
These checks do not establish repeatable cold-start push delivery or
production readiness.

### Choosing one offline phone

The device owner added the confirmation sequence in `7bdbd65`. The
orchestrator separated the empty address revision from the phone's
disconnect event in `ee5f387`. The wire owner reproduced all three
original failures against the previous Alpine executable in `70cdd96`.
The orchestrator extended the checks in `baf136b` and `1fa2bdf`. The
reload test owner added `5da1ea5`, integrated in `b2d2d42`. The
[selection contract](adr/upstream-access.md#authorization-after-a-mobile-wake)
describes why a gateway and the proxy can still disagree.

| Linux Docker verification by the orchestrator | Result |
|---|---|
| `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet` | 0xtlt Forge v0.2.2, exit 0 for each. 669 passed, 14 reserved for separate fixtures. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` with the component fixtures | Exit 0, 9 passed, including the 13 instrumented admission, wake and second-branch races. |
| `forge test --offline --locked -p ksip-media` with `--lib` and `--test rtp_flow`, each with `-- --ignored --test-threads=1 --nocapture` | Both exited 0 against separate RTPengine containers. Two negotiation and cleanup tests and three RTP flow tests passed. All 14 reserved tests ran. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:offline-baf136b .` | Exit 0. Alpine user 10001, image `sha256:dc698d1a9d247f16dc2355c7c9abf12c555317989947d7b48a8bbe35557b439d`. No subsequent server changes in this series. |
| [Offline device gate](../lab/parking/offline_devices_wire.py) in Docker without networking | On `a4962e4`, two correct wakes timed out and the stale device got an INVITE, exit 1 each. The new release passed 6/6 with each of two policy builds, exit 0. An initial direct-call test expected the parked Contact format. The ordinary path uses a canonical URI and restores the original PBX To. The corrected test asserts both and completes ACK and BYE with zero push events. |
| [Typed suite](../lab/parking/README.md) individual wire commands against the extracted release | Exit 0 for 10 late-fork cases and 16 typed checks. The 12-call churn gate passed with both the synthetic and access guests. Ten cancellations, one 30-second expiry and one successful subsequent call each produced one push and one cancellation. Three replaced generations retired. |
| `KSIP_SERVICES_IMAGE=ksip:offline-baf136b sh lab/services/run.sh` with the existing validated services guest | Exit 0. REST and both SQL adapters passed allow and deny. Writes were rejected. Taking PostgreSQL and MariaDB offline returned 503 with no completed SELECT. After restart all 12 probe assertions passed, including pending CANCEL, timeout and malformed proposals. Compose removed test containers and volumes. |
| [Reference comparison](../lab/reference/README.md) with the packaged image and the existing proxy guest | 23 fixture tests passed. Kamailio and KSIP each passed 5/5, exit 0. Both CANCEL reconstruction checks passed. The first provisional check received an incorrectly expanded path, exit 1. With the literal `/artifacts/ksip` it passed on the same captures, maximum delay 0.214 ms. Strict comparison exited 1, 3/4 matched. Only KSIP forwarded 180 after CANCEL 200 and before INVITE 487. |

The orchestrator verified zero active channels, refreshed credentials
and replaced only the isolated private edge. The deployed image hash
matched the local release. The policy remained
`8f3e7dc659a2ec8dbc62c7ae36e549c0889a1c3b090b10eb603127c4a9115cee`.
Rollback uses `ksip:late-a4962e4` with that same component.

The ignored `Invoke-KsipCalls.ps1 -Scenario all` run exited 0. Browser
audio and six headless Android cases passed. Both transfer REFERs received
202. The consultation INVITE followed the hold 200 and ACK. Two copies
of the consultation 200 received two ACKs. The phone sent BYE on each leg
and answered an incoming BYE with 403 before receiving both BYE 200s.
The original summary did not retain dialog identifiers. Foreground and
push rejections both returned 486. Five bidirectional audio and mute
checks passed. The client still logged SignalR errors. All 19 services
were running, Asterisk had zero calls and channels and the edge reported
zero restarts and no logged panic. The Android lab uses one phone. The
two-device evidence is from separate synthetic WS clients.

The orchestrator repeated `-Scenario 'attended transfer'` with temporary
numbered call and dialog labels in the ignored test copy. No assertions
changed. Browser audio, both phone media and mute checks, and transfer
passed, exit 0. The consultation dialog received an UPDATE between 180
and 200. The phone returned 403. After REFER 202 on the original dialog,
the phone issued one BYE on each leg. It then received a BYE on the
consultation dialog, answered 403 and received 200 for both of its own
requests. This establishes the message ordering. It does not identify
the internal client state when it replied. The original test source hash
was restored. Asterisk ended idle with zero edge restarts.

The orchestrator added the handset-first case in `cf7216b` alongside the
existing PBX-first case. Running `python3 -Bu scripts/access_server_wire.py`,
`python3 -Bu scripts/topology_wire.py` and `python3 -Bu scripts/parking_wire.py`
with the extracted Alpine executable and access guest in separate
network-disabled Linux containers passed 23/23, 24/24 and 13/13, each
exit 0. Both orders require the 403 and 200 to reach the proper peers
with their original Via, CSeq and Call-ID. These checks exercise proxy
correlation. They do not make the handset accept an incoming BYE or UPDATE.

#### Deferred-call coverage

This crosswalk follows the [deferred acceptance matrix](../ksip-plan/KSIP_Module_Replacement_Plan/10-testing-plan.md).
The tests exercise different profiles. A pass in one profile does not
establish their combined behavior in production.

| Requirement | Direct evidence and remaining limits |
|---|---|
| DEF-01, 02, 03 | [Online sibling and offline selection](../lab/parking/offline_devices_wire.py), [timeout and recovery](../lab/parking/deferred_churn_wire.py). The synthetic gateway records requests, not handset delivery. |
| DEF-04, 05, 06 | [Held policy decisions](../lab/parking/registration_race_wire.py) and [queued push cancellation](../crates/ksip/src/push/worker.rs). An accepted network send cannot be recalled. |
| DEF-07, 08, 09, 10 | [Late registration](../lab/parking/late_fork_wire.py) and [native preflight](../crates/ksip/src/access_server/park_path.rs). Two WS branches at most. No arbitrary dispatcher fork extension. |
| DEF-11, 12, 13 | [Retransmission](../lab/parking/deferred_churn_wire.py), [reload and traps](../lab/parking/typed_wire.py). Original generations drain under native retention timers. |
| DEF-14, 20 | [Durable reservation](../crates/ksip/src/push/publication.rs), [cancellation capacity](#cancellation-capacity-and-offline-audit) and [real process loss](#push-outcomes-after-ringing). Nine gateway cases passed per guest. No automatic replay after an uncertain send. Provider reconciliation and journal retirement are open. |
| DEF-15 | [Two registrar processes](../lab/cluster-sip/README.md) exercised UDP ownership on one host. Cross-host WS push delivery remains open. |
| DEF-16, 17 | [Quota tests](../crates/transaction/src/deferred.rs), [parking lab](../scripts/parking_wire.py) and an unrelated WS call during admission. No production capacity inference. |
| DEF-18 | [Named services probe](../lab/services/probe.py) checks cancellation and late results on the services profile. Combining remote lookup with a live mobile wake is separate work. |
| DEF-19 | [Four reloads and nine settled owner counters](#contact-preferences-and-settled-resource-checks) passed. Complete timer and media resource accounting under sustained combined load is open. |

### Second mobile branch on a ringing parked call

The new [late-fork policy](adr/upstream-access.md#a-second-registered-mobile-device)
is opt-in. The orchestrator defined the WIT in `8a5fded`. The native
transaction owner implemented staging and aggregation in `855cc92` and
the independent test owner added `0f3ef7a`. The runtime and guest owners
implemented `33b4dbf` and `e80455b`. The wire owner added `f05cb0a`.
The orchestrator integrated the access path in `8c52d86`, corrected
the listener and registration races in `595940f` and `a4962e4`, and
strengthened conformance and process checks in `ad785a2`, `2bd1770`
and `50d4b9a`.

| Orchestrator verification in Linux Docker with 0xtlt Forge v0.2.2 | Result |
|---|---|
| `forge test --offline --locked -p ksip-transaction --test late_parked` | Four passed on a shared listener. Switching WS and WSS to separate ports exposed three failures, exit 101. After checking the primary against its own listener, 4/4 passed, exit 0. |
| SDK owner, `sh lab/parking/build-generations.sh` and `sh lab/ws-upstream-policy/build.sh` | 15 synthetic components and three access variants built and validated. Use separate targets for the two guest projects with the same package name. An initial shared target produced the wrong build. Enabling late-fork without deferred routing was rejected. |
| `forge run --locked --offline -p ksip-runtime --bin failure_conformance --` with `--late-fork DIR`, `--deferred DIR` and `--access-deferred COMPONENT` | Exit 0 for each, including both the loopback and private PBX policies. Verified explicit denial, missing export, unreachable instruction trap, fresh resume, registration-only trigger, namespace, state and generation checks. |
| `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-features --all-targets -- -D warnings` | Passed on `a4962e4`, exit 0. Corrected three early-return lints during integration. |
| `forge test --offline --locked --workspace --all-features --quiet` | 668 passed, 14 ignored, exit 0 using the Docker bridge. The initial network-disabled run stopped on two media tests that use a UDP route to discover a non-loopback local address. |
| `forge test --locked --offline -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1 --nocapture` | Nine passed, exit 0 without networking. The existing offline submit test requires the base access guest. Using the typed guest there first returned Invalid, exit 101. The separate forced fork tests used the real opt-in access guest. |
| `forge test --offline --locked -p ksip-media` with `--lib` and `--test rtp_flow`, each with `-- --ignored --test-threads=1 --nocapture` | Two real RTPengine relay checks and three flow checks passed, exit 0. The losing branch received zero packets after teardown while the winner continued. Both isolated labs were removed. These five tests bring the combined total to 682. |
| [Held-result fixture](../lab/parking/README.md#typed-admission-and-resume) using `access_server::registration_admission_race` | With device B registering before A's approval returned, A initially received no INVITE, exit 101. A sibling had advanced the AoR revision. After exact device and flow revalidation, all 13 cases passed with the synthetic guest and again with the real loopback guest, exit 0. Includes first success, CANCEL, timeout and disconnect after Wasm approved B. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:late-a4962e4 .` | Exit 0. Alpine UID/GID 10001. Image `sha256:02a2343f25d984ae22bac602846e57b3404c0b1082afdad3debb05cf8197cfb1`. Extracted binary SHA-256 `554af02bf32e80b7c12ae09f184e344195f67f50320b58ba85a8c0c8a4edf1de`. |
| Network-disabled process gates on that executable | `typed_wire.py` passed 16/16. `late_fork_wire.py` passed 9/9 with both synthetic and loopback access authorization. In `5acbbbf` the extended synthetic gate passed 10/10 with an explicit Request-URI check and a third successful device registration that could not create another branch. Each exited 0. Initial fixture issues involved using a refresh to enroll a new handset and comparing the unqualified WS To against the qualified PBX To. Signed downgrade rejection and the old call's pinned decision after a valid upgrade both passed. |

The orchestrator verified the private PBX target and archive hash and
updated only the idle private edge. The first activation check failed.
The rollback container logged an invalid access credential snapshot.
After running the lab's existing snapshot refresh script, the earlier
image started normally. After another refresh the new image also
started. The configured maximum snapshot age remains 300 seconds.
The host and guest rollback pair is `ksip:typed-2a99c16` and its prior
policy. The new access policy SHA-256 is
`8f3e7dc659a2ec8dbc62c7ae36e549c0889a1c3b090b10eb603127c4a9115cee`.

The unchanged private `Invoke-KsipCalls.ps1 -Scenario all` run exited 0
on this pair. Browser-to-browser audio and six headless Android cases
passed. Both transfer REFERs received 202. The consultation INVITE
followed the 200 and ACK for the hold re-INVITE. The phone returned 403
to an early UPDATE after 180 and before the consultation 200. Two copies
of that 200 received two ACKs. Both attended BYEs received 200. Push
and foreground rejection returned 486. Both acceptance cases passed.
Five bidirectional audio and mute checks passed including both attended
legs. The client still logged SignalR errors. This suite used one phone.
The two-device assertions come from the separate network-disabled gate.

After teardown, image and policy hashes matched, the non-root edge had
zero restarts or logged panics, 19 lab containers were running and
Asterisk had zero active channels and calls. The rollback image and
guest hashes matched the previous pair. Test sources, credentials and
raw captures remain outside Git.

The tests exercise two mobile branches on the same parked INVITE with
PBX-owned media. They cover part of DEF-08 and DEF-09. Multiple initial
offline wake targets, an additional branch on an already two-way
dispatcher fork and relay-managed late append remain open. No new
acceptance group is credited. The earlier strict SIPp comparison remains
open and was not repeated on this build.

### Typed deployment and reload validation

The orchestrator found that finding nested export names did not ensure
that the callbacks had the expected types before publication. A component
could activate and fail on first use. Commit `2a99c16` checks both signatures
before activation. Commit `38abc7a` adds a valid component whose resume
result includes an extra variant. Commit `3a4acf8` strengthens the held
decision race fixture. The two fixture commits leave the release binary
unchanged.

| Linux Docker verification by the orchestrator | Result |
|---|---|
| `forge test --offline --locked -p ksip-runtime --lib named_callbacks_with_wrong_signatures_are_rejected_before_publication` | Before the fix, exit 101. With the fix, the complete runtime library suite passed 16/16. The deferred and both real access guest conformance runs below exited 0. |
| Clean `2a99c16`, 0xtlt Forge v0.2.2, `forge fmt --all -- --check`, `forge clippy --locked --offline --workspace --all-targets --all-features -- -D warnings`, `forge test --offline --locked --workspace --all-features --quiet` | All exited 0. 659 regular tests and 14 separately run tests passed (9 Wasm and access, 2 relay, 3 RTP), 673 total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:typed-2a99c16 .` | Exit 0. Alpine UID/GID 10001. Image `sha256:245654ed219154847085240391d0c4525410868c9fd387c9fc170d42ce0f2da1`. |
| `sh lab/parking/build-generations.sh` and `typed_wire.py` with the signed incompatible candidate | 12 real components built. The previous `5dbc748` binary failed the new gate with exit 1. The corrected release passed 16/16 including rejection, pinned calls, upgrade and retirement. The typed WS loopback guest passed 13 parking, 22 access and 23 topology probes. All corrected commands exited 0. |
| `forge test --locked --offline -p ksip --bin ksip --all-features -- --exact access_server::registration_admission_race --ignored --nocapture` | 8/8 twice, exit 0 each. Used `KSIP_RACE_COMPONENT` and `KSIP_RACE_WAKE_COMPONENT` with registration-only and allow policies, then the real loopback policy for both. In addition to five admission cases, held wake decisions covered CANCEL (487), expiry (503) and binding replacement (one INVITE, 488). Checked replay and gateway effect counts. |
| Linux Docker SIPp reference suite on both typed releases | Both engines passed 5/5 each. The strict comparator exited 1, matching 3/4 traces. After CANCEL 200 and before INVITE 487, KSIP forwarded the downstream 180 and Kamailio 6.0.1 suppressed it. Both CANCEL reconstruction checks, 23 fixture tests and the KSIP provisional gate passed. Maximum observed 180 forwarding delay on the corrected release was 0.272 ms. |
| Isolated services Compose lab with the corrected image, prebuilt services guest and the stages of `lab/services/run.sh` | Probe exited 0 with 12 passes. Exercised routes 100–109, real PostgreSQL, MariaDB and REST, denied writes, cancellation, timeout, malformed replies and 503. Both database outage probes failed closed without a completed SELECT. Removed the temporary project and lab volumes. |

The orchestrator verified the image and guest hashes and replaced only
the idle edge in the private lab. That release was
`ksip:typed-2a99c16`. The rollback image `ksip:typed-5dbc748` uses the
same guest with SHA-256
`5a4215e08d3c0d2a907d4606bc9961ec3dec720a77255ae1c498b73a9d8a9f3d`.
The private `Invoke-KsipCalls.ps1 -Scenario all` run on that earlier image
exited 1 after a controller connection abort during push acceptance.
An unchanged rerun exited 0 with browser audio, six Android scenarios,
five bidirectional audio and mute checks, two REFER 202s and both attended
BYE 200s. The phone again returned 403 to an early UPDATE.

On the corrected image the first run exited 1. Browser audio, push and
foreground accept and reject passed. Both transfer calls reached INVITE
200 and ACK, but Android had no inbound audio report at the first sample.
The test stopped each case before REFER. Asterisk was idle afterward.

An isolated repeat on the same image and guest with unchanged tests
exited 0. Browser audio and all six headless Android cases passed. The
five bidirectional audio and mute checks included both attended legs.
Both REFERs received 202, the two attended BYEs received 200 and both
rejections returned 486. The phone still rejected the consultation
UPDATE with 403. The client logged SignalR errors. The successful run
does not establish a cause for the intermittent startup failure. No
audio thresholds or time windows changed. The final checks found the
same image and guest, 19 running containers, no edge restart or logged
panic and zero active Asterisk channels or calls. All private test
sources and logs remain ignored.

### Typed mobile admission and resume

The orchestrator defined the [optional interface](../wit/deferred/policy.wit)
in `16cff53` and connected both decisions to the bounded access worker
and native owner in `5dbc748`. The runtime owner added strict export
validation and fresh Wasmtime invocations in `ede2028`. The guest owner
delivered the synthetic policies in `d30f640` and the opt-in WS policy in
`5197f6b`. The conformance and wire owners delivered `2eeb94c` and
`925d2af`. The orchestrator added upgrade and trigger tests in `9dfcf09`,
verified the actual access guests in `41131e4` and documented the
[deployment boundary](adr/upstream-access.md#typed-registration-continuations)
in `6e07716`.

| Linux Docker gate | Evidence |
|---|---|
| Clean `5dbc748` using 0xtlt Forge v0.2.2, `forge fmt --all -- --check`, locked offline workspace Clippy with all features, all targets and `-D warnings`, workspace tests with all features and browser-edge build | All exited 0. 658 regular tests and 14 separately executed fixtures (9 component and access, 2 relay, 3 RTP flow) passed, 672 total. The five forced race cases used the registration-only policy. The unrelated call completed while the first result was queued. The 503 arrived at 2.002 seconds. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:typed-5dbc748 .` | Exit 0. Alpine UID/GID 10001. Image `sha256:93ac2ebbc081e14dfaf375d5032ca32a43366dd404a83c5e5b4e09f23103c47f`. |
| Rust SDK image, `sh lab/parking/build-generations.sh` and `KSIP_WS_DEFERRED=1 sh lab/ws-upstream-policy/build.sh` | Forge built 11 synthetic components and two access components for different private targets. Component validation exited 0. The latter two exported the expected versioned interface. An invalid opt-in value was rejected. |
| `forge run --offline --locked -p ksip-runtime --bin failure_conformance -- --deferred DIR` and `--access-deferred COMPONENT` for each actual access guest | All exited 0. Verified the unreachable instruction trap, explicit deny, rejected state, fresh admission after trap, both triggers, stale revisions, changed tenant and missing state. Strict Clippy for the updated verifier exited 0. |
| [Typed gate](../lab/parking/README.md#typed-admission-and-resume), `typed_wire.py` against the extracted Alpine executable | Exit 0. Passed 15 checks across six processes. The signed downgrade was rejected, old waits completed through a typed upgrade and the previous generations retired. The earlier `2a6a655` executable exited 1 in the same fixture because no downgrade rejection appeared. Shell syntax and the individual Docker stages were checked separately. |
| Other network-disabled process gates against that release | Earlier-ABI resume 4/4 and reload 6/6. With the typed loopback access guest, parking 13/13, access 22/22 and topology 23/23. All exited 0. |

The typed event covers registration for one selected mobile binding.
Guest-selected deadlines, rearming, terminal events, multiple eligible
devices, adding to an existing fork and cross-process continuation
recovery remain open. These tests strengthen the existing deferred-call
group without changing the denominator.

### Registration during offline admission

The parking owner implemented pickup of a verified registration in
`78a4644` and the fixture owner supplied the wire harness in `15099be`.
The orchestrator distinguished ordinary mobile registrations from explicit
wakes, declines, missing tickets and unverified commits in `2a6a655`.
The [access decision](adr/upstream-access.md#authorization-after-a-mobile-wake)
describes the two revision checks, binding requirements and push suppression.
The [Docker runner](../lab/parking/README.md#registration-during-offline-authorization)
and additional time and concurrency assertions landed in `56b64c0` and
`b6dbf44`. Neither changed the release executable.

| Check | Result |
|---|---|
| Prior `3b81ddd` logic in an isolated Docker copy with the test adapter and dequeue barrier added | Forge exited 101. The ordinary registration case reproduced 403 before ringing. |
| Clean `2a6a655`, same Forge v0.2.2 format, strict Clippy, workspace tests and browser-edge build as below | All exited 0. 656 regular tests plus 9 isolated component and access fixtures, 2 relay and 3 RTP flow passed, 670 total. The 9 include the instrumented admission test. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:race-2a6a655 .` with the clean archive | Exit 0. Non-root Alpine UID/GID 10001, image `sha256:18af414520ddede3dee41af9a966f11982b21416c97c96e9fbd3d8f1f6104855`. |
| Extracted release binary with network-disabled Docker, `resume_wire.py`, `reload_wire.py`, `parking_wire.py`, `access_server_wire.py`, `topology_wire.py` | Respectively 4/4, 6/6, 13/13, 22/22 and 23/23. All exited 0. Reused the same verified guest inputs as the prior run. |
| Clean `b6dbf44`, Linux Docker with networking disabled, `KSIP_RACE_COMPONENT` pointing to the allow guest and `forge test --locked --offline -p ksip --bin ksip --all-features -- --exact access_server::registration_admission_race --ignored --nocapture` | Three consecutive exits 0. All five checks passed each time. Timeout 503 arrived at 2.006, 2.006 and 2.005 seconds. Releasing the queued result preserved identical replay with no delivery or gateway effects. The shell launcher passed a syntax check and its inner test command ran separately. |

The deterministic fixture pauses only consumption of parking policy
results in a test process. The native event loop, timers, real WS, UDP,
registration and Wasm workers continue. With one owner, an unrelated
outgoing call must finish before the original decision is released.
The release gates above exercise the normal process without the barrier.
These checks address DEF-06 and part of DEF-17 for this single-device
profile. They do not establish arbitrary fork append or load capacity.

The orchestrator verified the uploaded archive, matched image IDs, checked
for idle Asterisk channels and updated only the private edge.
The `3b81ddd` image remains available for rollback. During attended transfer,
the phone received a consultation UPDATE after 180 and before the INVITE
200. It replied 403. The copied Dart client's UPDATE handler requires
a confirmed session and otherwise replies 403. No client code changed
for this result. A retransmitted consultation 200 received a second ACK.
Both REFERs received 202 and the two attended BYEs received 200.
The private `Invoke-KsipCalls.ps1 -Scenario all` run exited 0. Browser
audio and all six headless Android cases passed, including both transfers,
push and foreground accept and reject. Both push cases began with the app
paused and SIP disconnected. Five bidirectional audio and mute checks
passed, including both attended legs. Client logs still included SignalR
errors. The post-run check found 19 running lab containers, zero active
Asterisk channels or calls, zero edge restarts and no logged edge panic.
The isolated services and synthetic identities are for lab acceptance only.

### Mobile resume authorization

The path and lab owners added a non-consuming registration check
(`57f5864`) and signed reload fixtures (`2bc9da3`). The orchestrator
connected the pinned inbound decision (`60fb840`), tested cancellation,
disconnect and expiry during policy execution (`17febb7`), and checked
concurrent waits, retransmissions and distinct Wasm failures (`709e9d7`,
`3b81ddd`). See the [migration requirements](adr/upstream-access.md#authorization-after-a-mobile-wake).

| Linux Docker check on clean `3b81ddd` unless indicated | Result |
|---|---|
| `forge fmt --all -- --check`, locked offline workspace Clippy with all features and targets and `-D warnings`, workspace tests with all features and browser-edge build | Forge v0.2.2, exits 0. 656 regular tests and 13 separately executed fixtures (8 Wasm, 2 relay and 3 RTP flow) passed, 669 total. |
| `sh lab/parking/build-generations.sh` in the Rust SDK image and `forge run --offline --locked -p ksip-runtime --bin failure_conformance -- --parking DIR` | Four components built and validated. Offline admission, inbound relay, drop or trap and recovery passed 3/3, exits 0. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:park-3b81ddd .` and isolated wire checks using the resulting Alpine executable | Build exited 0. `lab/parking/resume_wire.py` 4/4, `lab/parking/reload_wire.py` 6/6 and `scripts/parking_wire.py` 13/13, exits 0. The shell launchers were syntax checked. The build and process steps ran separately. |
| Earlier `9021549` executable with the new resume fixture | Exit 1. The parked call lacked the expected 503 from the pinned inbound denial. |

The first fixture attempts exposed an incomplete guest mode list, line
endings in a mounted script, a fifth generation exceeding the configured
limit of four, and a 503 retransmission while the harness delayed its ACK.
The corrected test parks two simultaneous calls under different generations,
activates the fourth generation, acknowledges each 503 immediately and
checks byte-identical replay without repeating a push or sending an INVITE.
No generation limit or retransmission timer changed.

The orchestrator verified the image archive and local and remote image ID
`sha256:4404331a65cf07604fc3ca9613f8dd51f80b0e7dd8f706bbb1fcade7a0addd8c`,
retained the prior image for rollback and recreated only the private deployment
edge. The policy remained unchanged. The ignored copy of
`Invoke-KsipCalls.ps1 -Scenario all` exited 0 against that edge. Browser
audio, both transfers and foreground and push accept and reject passed
(six headless Android cases). Both REFERs received 202, both attended
legs passed bidirectional audio and mute, and the incoming and outgoing
BYEs during attended transfer received 200. The phone returned 403 to an
early UPDATE during that transfer. The SignalR connection also logged
an error. These remain interoperation concerns. Post-run checks showed
19 running lab containers including the edge at UID/GID 10001, zero
edge restarts or logged panics and zero active Asterisk channels or calls.

This exercises the single-device access policy. It leaves the general
typed continuation, multiple eligible devices, appending to an existing
fork and strict reference comparison open. The lab group score is unchanged.

### CANCEL timers and the reference trace

The transaction and regression owners delivered `c4c3d42` and `403c94f`.
The orchestrator checked replay and cleanup at the updated fork boundary
in `da29c8a` and added the real-time [UDP test](../scripts/cancel_window_wire.py)
in `9021549`. See the [timer semantics](adr/transaction.md#downstream-cancellation-lifetime).
The strict reference difference is still visible.

| Linux Docker command or gate | Result |
|---|---|
| `forge test --offline --locked -p ksip-transaction --no-fail-fast` with the four new tests on the previous transaction code | Exit 101. All four new tests failed, including independent fork deadlines and CANCEL retransmission expiry. |
| Same command on the revised code | The first run failed the old cache expectation at 282,001 ms. The revised test checks that the winning 200 is still replayed at 32,019, 32,020 and 64,019 ms. At 64,020 ms both transactions and the group are gone and the winning dialog remains. Exit 0, 165/165. |
| Clean archive `9021549`, Linux Docker Forge v0.2.2 checks below | Format, strict Clippy, workspace tests and browser-edge build exited 0. All 653 regular tests and all 13 separate fixtures passed (8 Wasm, 2 relay and 3 RTP flow), 666 total. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:cancel-9021549 .` | Exit 0, Alpine runtime UID/GID 10001, image `sha256:648f8e0c6b8f067bf57fa048e31450b1869f9cbb578a908f520eed4d8da5af27`. |
| `python3 -Bu scripts/cancel_window_wire.py /tmp/ksip /fixtures/proxy.wasm` in network-disabled Docker | Using the extracted Alpine binaries, `43af689` timed out waiting for the 408 (exit 1). `9021549` forwarded 180 and three 183s, returned 408 at 32.013 s, ACKed a late 487 and sent no extra final (exit 0). |
| [Reference Compose lab](../lab/reference/README.md), individual commands with the same validated Rust proxy guest as `26a155c` | 23/23 fixture tests passed. KSIP and Kamailio 6.0.1 each passed 5/5. Both transaction reconstruction and KSIP provisional checks exited 0. Strict `compare.py` exited 1 with 3/4 matches. KSIP forwarded 180 in 0.212 ms after receipt, between 200 CANCEL and 487 INVITE. Kamailio suppressed it. |
| [C# proxy lab](../lab/csharp/README.md) repeated with the updated Alpine binary | Individual Compose commands exited 0. Both PBXs passed 7/7 each, serial 4/4, forks 6/6, denied calls 2/2. |
| `python3 -Bu scripts/access_server_wire.py` and `python3 -Bu scripts/topology_wire.py` with the extracted Alpine binary and existing access-server policy | Both exited 0 in network-disabled Docker. Access passed 22/22 and topology 23/23, including crossed BYEs, cancellation, non-2xx ACK and dialog routing after INVITE transaction expiry. |
| [RTPengine fork lab](../lab/media-fork/README.md), individual `docker compose up --no-build --pull never --abort-on-container-exit --exit-code-from probe --attach probe` runs with the validated Rust proxy guest | Exit 0 for `caller-cancel`, `early-loser`, `late-200`, `overlap`, `early` and `baseline`. The cancelled early stream stopped while the surviving branch kept exchanging PCMU. |

The orchestrator also ran the `d4d38cb` probe with
`KSIP_MEDIA_FORK_SCENARIO=cancel-timeout` against the same `9021549`
release. Both peers acknowledged CANCEL and sent a later 180 but withheld
their INVITE finals. The caller got one aggregate 408 at 32.005 s and
sent ACK. Both branches had exactly one offer and one untagged delete.
RTPengine reported both sessions absent after the retention window.
The probe exited 0. The private VPS stayed on its earlier build.

### C# proxy acceptance

The C# guest, configuration and lab owners delivered `5fec131`, `c51413d`
and `23c0acf`. The orchestrator integrated the build, Wasmtime restrictions,
server selection and captures in `976a0a5`, `43af689` and `6445af4`.
This extends the SDK evidence within the existing groups. It does not change
the score or the deployed private policy.

| Linux Docker gate | Observed result |
|---|---|
| Clean archive of `43af689`, Forge 0.2.2 workspace commands and separate fixture commands below | Exit 0 for format, strict Clippy, 649 regular tests, 8 real guest tests, 2 real relay tests and 3 RTP flow tests. All 13 skipped in the regular run passed separately. |
| `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:cs-43af689 .` | Exit 0. Alpine runtime user `10001:10001`, image `sha256:46ad22e7850e6573916ff8e078edbafe8da558c399af39de8af480ccb4ee8b65`. |
| [SDK build and composition](../sdks/csharp/README.md), diagnostic and proxy, then `wasm-tools validate --features component-model artifacts/csharp-proxy.wasm` | Exit 0. Both final .NET builds had zero errors and warnings. Native mock tests passed. Tested proxy component SHA-256 was `e168f7e10dd9c58293f4d53202c16e96c03620b66de8bef896a03a908ffb2957`. |
| `forge run --locked --offline -p ksip-runtime --bin proxy_conformance -- --csharp /fixtures/csharp-proxy.wasm` | Exit 0 for five logical targets, six replies, initialization, strict linker rejection, diagnostic isolation, ACK safety, edits, services and non-UDP relay rejection. |
| Same Forge command with `--bin proxy_conformance -- /old/proxy.wasm` and `--bin conformance -- --csharp /fixtures/csharp-clock.wasm` | Both exited 0. The original guest and diagnostic trap recovery still passed. |
| [Diagnostic lab](../lab/csharp/run.sh), same server image | Probe exit 0, 7/7. Strict profile rejected clock imports and the proxy rejected a listener override. Both negative starts returned nonzero with the expected error. |
| [Proxy lab](../lab/csharp/proxy-run.sh), same server image and validated component | Probe exits 0. Asterisk A 7/7 and B 7/7 including PCMU echo, answer, rejection and cancellation. Serial 4/4 with A's 503 preceding B's INVITE. Controlled peers 6/6 including sibling cancellation, crossed successes and all-negative aggregation. Two denial checks passed separately, 26/26 overall. |

The orchestrator ran the individual Docker Compose commands from PowerShell,
with all probes inside isolated Linux networks. The shell wrappers were
syntax checked separately. An initial offline build warned that NuGet audit
feeds were unavailable. The clean builds used network access. The first
untrusted probe exited 1 after waiting for a 403 from the native ingress
filter. With `6445af4` the A suite runs positive calls first and proves
arrival at KSIP by Call-ID before accepting silence for the untrusted
source. A trusted request for an unknown user must get 403. Neither may
reach either PBX. No server behavior changed for this correction. The
other three suites used the original fixtures. The C# gate covers synthetic
fixed-peer UDP calls only. The echo test uses direct media.

### Other integrated evidence

- Topology owner and orchestrator, `2a74479` and `2066062`. After
  transaction reaping, live dialog policy records and outstanding native
  reservations protect the alias. A completed call no longer occupies
  a route slot for up to an hour. The deterministic capacity check
  filled all 512 slots and exercised reclamation and live retention.
  Focused Docker Forge tests passed 4/4. On a clean archive the
  formatting, strict Clippy, workspace and separate fixture commands below
  exited 0. Standard tests passed 648, with all 13 ignored tests passed
  separately, 661 total. The same multistage browser-edge build as below
  yielded non-root `ksip:fork-2066062` with image ID
  `sha256:9f03e37cc32ff75ed6f9e6fcf49cb15a95839e32dfa60d7dffac0069c46a40ff`.
  With this binary and the existing access-server policy,
  `python3 -Bu scripts/topology_wire.py` passed 23/23 in network-disabled
  Linux Docker, exit 0. Both calls on one WebSocket remained usable
  after 33 seconds. An alias from the other live dialog, a loop and a
  duplicate Route header failed to reach the PBX. Valid BYEs restored
  distinct private targets. This completes TOP-01 in the
  [supported single-hop access profile](../lab/topology/README.md).
  The mappings are process-local. No arbitrary multi-hop restoration,
  anonymous identity, SDP masking or restart survival is implied.
  The standard `python3 -Bu scripts/access_server_wire.py` gate passed
  22/22 against the same release and policy, exit 0.

- Orchestrator, `72a4145` probe against the Alpine `2066062` release and
  validated proxy guest below. The same isolated fork Compose command
  exited 0 for `early-loser`, `early` and `baseline`. In the new case
  the caller received 11 PCMU packets and B received 10 before A answered.
  After CANCEL, 487, ACK and tagged deletion, B sent at least 20 more
  packets without any further delivery to the caller. The caller and
  winning A still received packets and both sessions were removed.
  The probe checks counters after a 150 ms drain interval. Docker
  fixture tests passed 6/6. This extends MED-04 without extra group credit.

- Orchestrator, [reference lab](../lab/reference/README.md) at clean
  `26a155c`. The pinned Kamailio 6.0.1 and SIPp 3.7.3 probe images were
  built from the archive and run sequentially with the documented
  Compose profiles and prebuilt images. Each probe exited 0 with 5/5
  checks. `python3 -B cancel_gate.py` and
  `python3 -B provisional_gate.py /artifacts/ksip` exited 0.
  `python3 -B compare.py` exited 1 with 3/4 matches. KSIP forwarded
  180 in the early CANCEL case within 0.563 ms. The reference suppressed
  it. Both delivered 200 CANCEL and 487 INVITE. The comparator remains
  unchanged. P0 reference replay is the outstanding integrated group.
  The wrapper itself was not used. Docker reference fixture tests
  passed 23/23.

- Media, host and transaction owners with orchestrator integration,
  `63c5854`, `2dcf7b2`, `1bdfed5` and `fa733d4`. See the
  [media decision](adr/rtpengine.md) for opt-in settings, ownership and
  timeout policy. The first focused run exposed three early-dialog
  assertions, including replay after failed media. Tests now distinguish
  a reserved dialog from a confirmed one. A subsequent regression test
  exited 101 because an INVITE retransmission still returned the losing
  183 after 486. The fork cache now tracks the provisional response's
  owner and invalidates that entry. Strict Clippy initially flagged a
  nested condition. After correction, Docker Forge transaction tests
  passed 161/161 and strict Clippy exited 0.

- Orchestrator, clean archive `26a155c`. Repeated the full workspace and
  separate fixture commands recorded below with Linux Docker and
  0xtlt Forge 0.2.2. Formatting, strict Clippy and the browser-edge build
  exited 0. Standard tests passed 647 with 13 ignored. All 13 passed
  separately (8 component, 2 relay and 3 RTP), 660 total.
  `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:fork-26a155c .`
  exited 0. Docker reported UID/GID 10001 and image ID
  `sha256:43e97c9bdca837b0e8880346917645ab851c5996533dfce3726ef4374ef69256`.
  The Rust proxy guest rebuilt and validated with the same command and
  SHA-256 as the earlier fork gate below.

  The [fork](../lab/media-fork/README.md) and [delayed offer](../lab/media-late/README.md)
  owners supplied the fixtures. Docker fixture checks passed 6/6 and 2/2.
  The first delayed probe dialed the parallel extension and exited 1.
  `3504a89` selects the single-peer route. With the clean image and guest,
  `docker compose -f lab/media-late/compose.yml up --no-build --pull never --abort-on-container-exit --exit-code-from probe`
  and the same command for `lab/media-fork/compose.yml` exited 0 across
  six fresh isolated projects. All projects were removed.

  | Scenario | Relay and SIP evidence |
  |---|---|
  | MED-02 early | Caller received 11 PCMU packets and peer received 10 before 200. The 183 and 200 shared a tag and rewritten SDP. Only one NG answer ran. After loser cleanup counts reached 1,614 and 1,613. |
  | MED-03 delayed | No offer on INVITE. Tagged 200 carried the offer, two ACKs delivered the same rewritten answer, and PCMU flowed both ways. One NG offer, answer and delete. No session after BYE. |
  | Fork regressions | Baseline, crossed 200s, late 200 after CANCEL and caller CANCEL all passed independent cleanup checks. |

  These cases use synthetic SIP peers and real RTPengine. The early
  profile requires trusted direct branches. The delayed profile requires
  one UDP peer. Neither case establishes general SDP renegotiation.

- Cluster owner and orchestrator, `9c36507` and `9c4ff65`.
  Used `docker build -f lab/maintenance/Dockerfile.rolling --build-arg OLD=ksip:fork-f8b8dbc --build-arg NEW=ksip:fork-26a155c -t ksip:cluster-26a155c lab/maintenance`.
  Ran `python3 -Bu rolling.py`, `python3 -Bu live.py` and
  `python3 -Bu upgrade.py` with network disabled and capabilities dropped
  in that Docker image. Build and all final gates exited 0. The
  [independent listener gate](../lab/maintenance/README.md) passed six
  milestones and the [two-node gate](../lab/cluster-sip/README.md)
  passed 14 scenarios. The location guest SHA-256 was
  `573944caf7b095759dadef96ea55d102575a38d2c3700f78f0f8f76c706f1a1b`.
  The first upgrade run exited 1 after incorrectly waiting for a process
  exit on an incompatible checkpoint. The cluster worker validates disk
  state asynchronously. The corrected gate verifies explicit revocation,
  remote denial before and after a fresh owner registration, successful
  local registration and byte-for-byte preservation of the checkpoint.
  Both mixed-version role orders, old/old, new/new and rollback passed
  two-hop calls, CANCEL and owner-loss denial across fresh epochs.
  This closes the tracked upgrade and recovery group for this same-host
  deployment. Cluster transitions restart both pinned processes and incur
  downtime. The independent listener drain test uses a separate profile.
  Multi-host failover and live socket or transaction migration remain outside
  this evidence.

- Native fork and host owners, `ecf8333`, `92f03f1`, `e9d979e` and
  `17d9187`. An explicit `proxy.group.media_single_dialog` assertion
  allows two trusted direct UDP endpoints with RTPengine. Native
  reservations, deadlines, completion checks and cached replies are
  independent for up to eight tags per branch. Overflow returns a media
  failure without forwarding raw SDP. Ordinary ungrouped routing still
  uses its original relay identity. Expired tickets cannot fall through
  to ordinary relay dispatch. The first release attempt failed to compile
  because a worker read a private field. A read-only accessor now exposes
  whether the relay operation was definitely unsent. Docker Forge
  transaction tests passed 153/153, strict Clippy exited 0.

- Orchestrator and lab owner, [two-target media lab](../lab/media-fork/README.md),
  `35d5077`, `8a5106f`, `f8b8dbc` and `8780b97`. The first running
  candidate passed cancellation but failed the late second answer test
  (exit 1). With a shared NG call ID, the caller lost its media sink after
  the second BYE. Each branch now has an independent relay call ID based
  on its native Via branch. SIP headers keep the original Call-ID.
  The probe observes each NG operation and verifies absence of both
  sessions after native retention. It issues no delete commands.

  Clean `f8b8dbc` Alpine build with `KSIP_FEATURES=browser-edge` and
  UID/GID 10001, image ID
  `sha256:3d3b18b551386a60dce801b7922432b3beb5049db6530840ba7fa143e9374dd0`.
  The SDK image lacked the offline wit-bindgen index. Rebuilt the guest
  in Linux Docker with `forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features proxy-lab`,
  then `wasm-tools component new` and `wasm-tools validate --features component-model`,
  exit 0. Component SHA-256
  `d68d8e0d15bbdd1be3aa5e7460c17da17d4018d72989c468b958386478c7a729`.
  The four runs used the same binary and component with isolated
  `docker compose -f lab/media-fork/compose.yml up --no-build --pull never --abort-on-container-exit --exit-code-from probe`
  projects, each removed after completion. The fourth scenario used the
  updated probe in `8780b97`. Fixture tests passed 5/5.

  | KSIP_MEDIA_FORK_SCENARIO | Probe exit | Observed behavior |
  |---|---:|---|
  | baseline | 0 | CANCEL, 487 and ACK on the losing branch. After its deletion the winning PCMU stream continued. Caller and peer received 1,617 and 1,616 packets. |
  | late-200 | 0 | Second 200 at least 400 ms after CANCEL. Both dialogs delivered two-way PCMU and independent ACK/BYE. First retained media after second ended. |
  | overlap | 0 | Both finals sent within 50 ms and received before either ACK. Both dialogs completed with media and teardown. |
  | caller-cancel | 0 | Two branch CANCELs and 487 ACKs, one upstream 487 and no relay answer on either branch. |

  This earned the real fork teardown group. The later negotiation
  evidence above covers early SDP and delayed offers.
  The SIP endpoints are synthetic. This does not establish media through
  a downstream forking proxy, WebRTC on forks, Asterisk fork media, or
  failover of relay sessions.

- Orchestrator, clean `6286a1b`. The first full run on `f8b8dbc` exited
  101 because `media_late_proof` expected fork metadata for a plain
  Relay decision. The corrected test drives both routing decisions and
  checks the NG identities separately. This revision changed only the
  test. Repeated the full workspace and separate Forge commands in the
  table below. Formatting, strict Clippy and all tests exited 0 under
  Linux Docker with 0xtlt Forge 0.2.2. 637 standard tests plus 8 component,
  2 relay and 3 RTP tests passed, 650 total.

- Deployment orchestrator, `6895c92`. Local and VPS image IDs matched
  `sha256:672aeccc5442cc8de1e3e20c91daac7914ea6698a977ccf241e1fa49395b120e`
  (UID/GID 10001). With zero active PBX channels or calls, refreshed
  the short-lived credential snapshot and recreated only the edge,
  retaining the previous image for rollback. The ignored private copy ran
  `Invoke-KsipCalls.ps1 -Scenario all` against the VPS with a headless
  Android emulator, exit 0. Browser audio passed. All six Android cases
  passed, covering attended and unattended transfer, wake and foreground
  accept and decline. Bidirectional audio and mute passed on both
  attended legs. The phone initiated two BYEs during transfer and
  received two 200s. It also returned 403 to a concurrent incoming BYE.
  The copied Dart client's BYE handler rejects requests in unsupported
  session states. The trace does not identify the exact internal state.
  No client behavior was changed to hide this result. The run ended
  with zero active Asterisk channels and calls, zero edge restarts and
  no panic in the edge log. Client logs still showed intermittent
  SignalR and avatar request failures. The scope is call acceptance.
- Orchestrator `6a278a9`. Extended the crossed-BYE test to assert one
  confirmation and one matching end event for two successful hangups,
  one rejected hangup or one timed-out hangup. The surviving transaction
  can still finish after the other expires. All 149 transaction tests and
  strict all-target transaction Clippy passed again in Docker, exit 0.

- Orchestrator, `6895c92`. A private attended transfer inspired a new
  WS-to-UDP regression. When the PBX initiated BYE, KSIP rejected the
  phone's own BYE with 491 before it reached the PBX. The new wire test
  timed out on `5a7ce84` (exit 1). The fix tracks one transaction ID
  per direction. A rejection or timeout releases only that direction.
  The first success ends the matching dialog once. Both transactions
  retain independent replies, including on retransmission. Overlapping
  BYEs from the same side still receive 491. Docker
  `forge test --offline --locked -p ksip-transaction --all-features --quiet`
  passed 149/149 and strict transaction Clippy exited 0.

  Repeated the full command set below on the clean `6895c92` archive,
  all exit 0. Formatting and strict Clippy passed. Forge passed 631
  standard tests plus 8 component, 2 relay and 3 RTP tests, 644 total.
  The non-root Alpine release passed 14 cluster, 22 access, 18 topology,
  13 parking and 6 reload scenarios, 73 total. The six rolling upgrade
  milestones passed from `db4dc57` to this release. The follow-up
  `c22b3c1` harness reran access and topology with the same binary and
  exact Call-ID, CSeq and Via assertions. Access passed 22/22 and
  topology 19/19, adding one distinct scenario. This checks independent
  transport of a WS 403 and PBX 200. It cannot guarantee that an actual
  endpoint will accept either hangup.

- Cluster, registrar, transaction and integration owners, `2358b2b` through
  `db4dc57`. The [two-node lab](../lab/cluster-sip/README.md) passed
  8 initial and 6 deferred scenarios on separate KSIP processes with
  separate credentials and a supervisor on one Linux host. The replica
  sends to a PID/UID-verified owner over Unix sockets. The owner rechecks
  the registration revision and live endpoint before forwarding. Tests
  cover both Via and Record-Route hops, ACK/BYE, CANCEL/487, withdrawal,
  expiry, owner loss and fenced restart. Local registration remains usable
  on peer loss. Old checkpoints cannot authorize delivery after restart.
  This earns the cross-node reconciliation group for authenticated UDP.
  It does not cover a network between hosts, election, autonomous failover,
  multiple eligible contacts, WS, NAT or migration of live transactions.
- Deferred owner and orchestrator, `6bcb3b3`, `fa51bc3`, `ea49b9b`,
  `db4dc57`. An explicit durable empty record and a guest-approved
  location can authorize a short wait. The caller revision, generation
  and peer epoch remain pinned. The six extra cases check a single
  late branch after retransmission, cancellation, expiry, caller replacement,
  quota recovery and owner loss. This profile has no push integration.
  Orchestrator `5a7ce84` fixed a redundant snapshot write that briefly
  revoked valid offline proof on each unchanged heartbeat. The regression
  failed with NeedsReconciliation (exit 101) before the fix. Docker
  `forge test --offline --locked -p ksip --test cluster_host_process --all-features -- --test-threads=1`
  passed 12/12 (exit 0), including restart and storage failures.
- Orchestrator, clean `db4dc57` and `5a7ce84` archives. All commands below
  exited 0 under Linux Docker with Forge 0.2.2. The standard tests used
  the Docker bridge for the unreachable UDP fixture. An earlier incomplete
  source copy lacked the WS test certificates. Network isolation also
  prevented that UDP fixture from sending. The component gate used the
  access-server policy with its expected target 127.0.0.1:5090 after a
  mismatched fixture failed. The relay tests used the internal networks
  of `lab/media/compose.yml` and `lab/media/rtp-flow.compose.yml`.

  | Command | db4dc57 | 5a7ce84 |
  |---|---:|---:|
  | `forge fmt --all -- --check` and `forge clippy --locked --offline --workspace --all-targets --all-features -- -D warnings` | clean | clean |
  | `forge test --offline --locked --workspace --all-features --quiet` | 628 passed | 629 passed |
  | `forge test --offline --locked -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1` | 8 | 8 |
  | `forge test --offline --locked -p ksip-media --lib -- --ignored --test-threads=1` | 2 | 2 |
  | `forge test --offline --locked -p ksip-media --test rtp_flow -- --ignored --test-threads=1` | 3 | 3 |
  | **Forge total including 13 separate checks** | **641** | **642** |
  | `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:access-<revision> .` | Alpine | Alpine |
  | `python3 -Bu lab/cluster-sip/live.py` | 14 | 14 |
  | `python3 -Bu scripts/access_server_wire.py` | 21 | 21 |
  | `python3 -Bu scripts/topology_wire.py` | 18 | 18 |
  | `python3 -Bu scripts/parking_wire.py` and `python3 -Bu lab/parking/reload_wire.py` | 13 + 6 | 13 + 6 |
  | **Separate process scenarios** | **72** | **72** |

- Orchestrator `d2a1b4c`, [rolling upgrade](../lab/maintenance/README.md).
  The documented Docker build with OLD=ksip:access-db4dc57 and
  NEW=ksip:access-5a7ce84 and the isolated `python3 -Bu rolling.py` run
  exited 0. All six milestones passed, including rejecting a malformed
  guest, restoring the old binary and sequentially upgrading both
  servers. The harness chooses the server for each new call. The full
  fourth P4 group stays open for clustered recovery and version
  compatibility beyond a shared ABI on independent UDP listeners.
- Access owner `03aa72d`, [route privacy](../lab/topology/README.md).
  Process-local aliases now protect the proxy Record-Route in addition
  to the earlier Via handling. The wire gate covers forged and preloaded
  routes in both directions. This mode excludes parking, restart recovery
  and arbitrary downstream route sets. Identities and SDP remain visible.
- Reference owner `13b6541`, [early CANCEL replay](../lab/reference/README.md).
  The independent provisional gate passed the frozen KSIP capture and
  rejected the missing 180 in the reference control. Docker fixture tests
  passed 23/23. The unchanged strict comparator still exits 1 with 3/4
  matches. The full wrapper has not been rerun.
- Media owners `6c18e16` through `8138806`. Bounded reservations and
  cleanup tickets now cover unstarted, unsent, tagged and retained
  branches. Focused Docker Forge tests passed 11 fork, 53 engine and
  17 host media cases (exit 0). The [fork lab](../lab/media-fork/README.md)
  passed 4 fixture checks and failed closed against an older server.
  Those checks simulated admission. The later live gate above supersedes
  this earlier result for the two-direct-endpoint profile.
- Deployment orchestrator, `db4dc57`. With zero active PBX calls, replaced
  only the KSIP edge on the private VPS. The first startup rejected the
  expired credential snapshot. Running the existing refresh helper
  and starting the edge restored service without changing the TTL.
  `Invoke-KsipCalls.ps1 -Scenario all` exited 0. Browser audio and all six
  headless Android cases passed. Asterisk reported zero active calls and
  channels. The attended trace contained a client 403 to an incoming
  BYE and a 491 to its outgoing BYE. This deployment uses the access
  and parking profile, separate from the cluster and topology tests.

## Earlier evidence by revision

The following entries describe the code at the time of each check.
Later checks above supersede earlier limitations only where explicitly tested.

- Orchestrator, clean archive `4c2cf9c`. The initial format gate at
  `0782f93` exited 1 on module order. Linux Docker `forge fmt --all`
  corrected it. These commands ran with 0xtlt Forge 0.2.2 in
  `ksip-dev:0.2.2` on the corrected archive. All exited 0.

  | Command | Result |
  |---|---|
  | `forge fmt --all -- --check` | Clean |
  | `forge clippy --locked --offline --workspace --all-targets --all-features -- -D warnings` | Clean |
  | `forge test --locked --offline --workspace --all-features --quiet` | 603 passed, 13 reserved for separate runs |
  | `forge test --offline --locked -p ksip -p ksip-ws-edge --all-features -- --ignored --test-threads=1` | 8 passed with actual components |
  | `forge test --offline --locked -p ksip-media --lib -- --ignored --test-threads=1` | 2 passed with the relay in `lab/media/compose.yml` |
  | `forge test --offline --locked -p ksip-media --test rtp_flow -- --ignored --test-threads=1` | 3 passed with `lab/media/rtp-flow.compose.yml` |
  | `forge build --offline --locked -p ksip --features browser-edge` | Built the server for the process checks below |
  | `python3 scripts/access_server_wire.py` | 21/21 |
  | `python3 scripts/topology_wire.py` | 14/14 |
  | `python3 scripts/parking_wire.py` | 13/13 |
  | `python3 lab/parking/reload_wire.py` | 6/6 |

  Total 616 Forge tests and 54 separate process scenarios. The isolated
  component run used the validated location, host conformance, WS policy
  and parking allow/deny artifacts from `5788723` with unchanged Rust SDK
  and WIT sources. Relay tests used internal Compose networks that were
  removed after testing. The PCMU and PCMA tests exchanged actual RTP.
  Tests drove branch creation, cancellation and losing-branch cleanup
  directly while checking that the winning branch retained media.
- Media owners, `7ed0088`, `0fcf9e3`, `3d4b911` and `5a77aa2`.
  Native media dispatch checks ownership and retains bounded evidence
  of unsent work. Ambiguous delivery cannot release a reservation as
  unsent. Enabling SIP forks with media still requires end-to-end evidence
  for early SDP, extra dialog tags, multiple late 2xx, fanout bounds and
  cleanup on real downstream targets.
- Topology owner, `0782f93`. The opt-in `access.hide_via_topology`
  profile reserves capacity before admission and hides lower Via hops.
  Correlation and the pinned peer guard restoration, including CANCEL
  and authenticated retries. Extra forged Via hops fail closed. This
  profile excludes push and parking. Record-Route, From, To, Call-ID and
  SDP remain visible. The broader topology group remains open.
- Cluster owner, `ef77e35`, [single-host bridge](../lab/cluster-sip/README.md).
  The process tests cover local peer identity, allowed scopes, atomic
  checkpoints and invalidation on peer loss. Recovery requires an external
  epoch fence and a fresh authoritative snapshot. The bridge has no live
  SIP registrar integration. Cross-node delivery, failover and rolling
  deployment remain open.
- Orchestrator, private VPS, clean `e9084ad`. The multistage
  `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:access .`
  produced Alpine 3.24.3, UID/GID 10001, image ID
  `sha256:2a241fbbcfa1dae5691b8f9a665ff8b3bc00cafbd0541a23b987a233af755a12`.
  The VPS matched the local image. Only the edge was recreated after
  checking for active calls. This deployment predates the later Via,
  cluster and maintenance changes.

  The ignored private harness ran `Invoke-KsipCalls.ps1 -Scenario all`,
  exit 0. Browser peers exchanged audio. Headless Android passed 6/6
  covering foreground answer and decline, FCM wake answer and decline,
  and attended and unattended transfers. Both transfers passed audio
  and mute checks. On wake answer the caller received 95, 0 and 97
  packets before, during and after mute. FCM accepted two invitations
  and two cancellations. Four PBX re-INVITEs completed 100/200/ACK.
  Android returned 403 on an early UPDATE.

  Without a restart, `Invoke-KsipCalls.ps1 -Scenario 'attended transfer'`
  exited 0 with audio and mute on both legs and two successful PBX
  re-INVITEs. Crossed BYEs saw 491 and 403. Both runs ended with zero
  active Asterisk calls and channels. Across the runs, 9/9 WebSocket
  handshakes succeeded with no registration, contact-update or ambiguous
  destination warnings. Some secondary-destination calls were denied.
  The successful rerun leaves the earlier intermittent Android inbound
  audio failure unexplained. The private fixture changes and earlier
  failures are retained below for comparison.

- Media owners and orchestrator, [browser media lab](../lab/media-browser/README.md).
  Clean `2ae348c` passed twice. After the host switched to native media
  work dispatch, clean `5a77aa2` passed on the multistage non-root Alpine
  image `sha256:977d18958df941ab72ef2eab1d9f71175f0ae1a11e4801dc79a5143310354982`.
  The validated proxy guest was unchanged from `62c2642`. The isolated
  Compose command used `up --no-build --pull never --abort-on-container-exit --exit-code-from browser`,
  exit 0. Chromium sent and received 61 packets and decoded 9,440 samples.
  The synthetic PCMU endpoint decoded 60 packets. The probe checked both
  relay directions, selected ICE endpoint, DTLS, SRTP, rising audio energy,
  ACK, BYE/200 and removal of the RTPengine call. The initial SIP 500
  resulted from retained browser metadata in the converted SDP. Only the
  validated relay output accepts the specific retained fields. A separate
  headless playback issue required retaining the browser audio element.
  This path uses a fixed test WS-to-UDP bridge, one caller and a synthetic
  endpoint. It does not establish Asterisk handling on this WebRTC path,
  PCMA audio or relay teardown across concurrent SIP forks.

- Maintenance owner and orchestrator, clean `62c2642`. Built KSIP and
  its validated proxy guest with the [CDR build commands](../lab/cdr/README.md).
  `sh lab/maintenance/run.sh` exited 0. Idle SIGTERM stopped normally.
  During active drain, readiness and new trusted INVITEs returned 503.
  An untrusted sender got no reply. The existing INVITE retransmission
  got 200, CANCEL/487/ACK and established BYE succeeded. A short timeout
  exited nonzero with uncertainty reported. A longer deadline allowed
  native transaction retention to expire and the server exited 0. This
  and the separately tested signed restart gate cover maintenance on a
  single UDP proxy. Worker joins can outlast the application deadline.
  Multi-node rolling deployment, transparent failover and combined
  profiles are outside this result.
- Access owner and orchestrator, `e9084ad`. On frozen `13787f5`, a
  second registration for the same device while its first socket was
  still open reproduced a missing inbound INVITE. The clean fixed archive
  passed 583 tests with 13 ignored plus formatting and strict Clippy.
  The browser-edge build and `python3 scripts/access_server_wire.py`
  passed 21/21, exit 0. Only the current binding received the INVITE.
  Eligibility is checked before policy and at commit. Different valid
  devices remain ambiguous, and native ACK/BYE survive registration expiry.
  This reproduces a cause of the observed symptom. The old live diagnostic
  did not identify which or how many bindings were present.
- Orchestrator, `68365e3`, non-root Alpine runtime
  `sha256:666ab84bc236904c7f91340ae64037b85d8e7eff3a8e210b3d3a49e61bef07ed`.
  `sh lab/services/run.sh` passed all 12 checks, exit 0, with the validated
  services component from `5788723` and unchanged Rust guest and WIT sources.
  PostgreSQL and MariaDB both denied writes and yielded HTTP 503 during
  actual outages. Recovery, REST, routing denials, cancellation, timeout
  and malformed service proposals passed in an isolated network.

- Access, deferred and orchestration owners. The clean `ed6e1d5` browser
  build failed on the new generation field until `13787f5` connected the
  server. That archive passed the three workspace gates with 577 passed
  and 13 ignored, then 20/20 access wire scenarios, exit 0. At clean
  `68365e3`, `KSIP_PARKING_TARGET_VOLUME=ksip-gate-482fdcf sh lab/parking/run-reload.sh`
  passed 6/6 process cases, exit 0. The built browser-edge binary was
  `ebfda30ef9a321e258b21b76662b6c1fa2166e01f22a24d427c3ae4663117bb9`.
  Two native waits survived two signed policy changes. New work was
  denied by generation 2, a stale candidate was rejected, and generation
  3 admitted new work. One original wait resumed and one cancelled.
  Generations 1 and 2 retired when native state drained. This is the
  legacy single-owner access profile. The fixture did not suspend
  introspection in flight or simulate distributed resumption.
- Orchestrator, separate `-Scenario 'attended transfer'` run on the
  same private VPS release, exit 1. Registration received the mobile
  grant. One second later the PBX INVITE was retransmitted without
  reaching the phone. The server logged an ambiguous PBX destination.
  At this revision the diagnostic combines zero matches and multiple
  matches. The call ended with zero active PBX channels. This failure
  occurred before the audio measurement in the preceding run.

- Orchestrator, repeat of the matched-row `c6f7c66` deployment. Browser
  audio and five of six Android scenarios passed, exit 1. Both wake cases
  passed again with two accepted FCM invites, two accepted cancels, zero
  registration warnings and zero Asterisk contact-update errors. Push
  accept received 95, zero and 96 packets. The first leg of the attended
  transfer established 200 and ACK but Android lacked inbound audio stats
  at the original two-second check. The PBX logged two DTLS packets before
  ICE completion. The log does not prove the cause. The call terminated
  cleanly and Asterisk ended with zero active channels. The earlier 6/6
  is a scenario coverage result, not a repeatability guarantee.
- Host owner and orchestrator, clean `93b0e90` with the existing host
  target volumes. The [typed conformance lab](../lab/typed-conformance/README.md)
  exited 0 with four process/ABI gates, 34 focused tests, strict Clippy
  and formatting. Restart loads the explicitly fenced signed generation
  or fails closed. A crash after the external checkpoint advances recovers
  the authorized generation on startup. Lock failures and stale sequences
  were rejected. An independent trusted publisher must maintain the
  monotonic counter and the documented locking and sync protocol.
- Cluster owner, `aeb7c8d`. Five coordinator and three two-process
  [cluster tests](../lab/cluster/README.md) passed with strict Clippy.
  Acknowledging a pending checkpoint after revocation, owner loss or an
  epoch change cannot republish the staged partition. The owner used a
  real registrar. The storage adapter and transport were test fixtures.
  This is not a verified route between two live KSIP servers. Orchestrator
  clean all-feature workspace checks at this revision passed 571 tests
  with 11 ignored, exit 0.
- Media and transaction owners, `3390074`, `37f65cd`, `af151e7`,
  `396a9c0` and `ea57d95`. The orchestrator ran the clean formatting,
  strict Clippy and all-feature Docker Forge gates, exit 0, 576 passed
  and 12 ignored. The optional WebRTC bridge pins trusted UDP ingress,
  browser and PBX addresses. Independent fork offers, staged answers
  and cancellation of unsent offers have native test coverage. The
  combined fork/media mode remains disabled. These checks alone provide
  no browser audio or relay cleanup credit.

- Orchestrator, same private `c6f7c66` release after changing only the
  dedicated Asterisk ODBC fixture to matched rows. The verified non-root
  VPS image was `sha256:e1ed6dd366d51527c34a1b3fc950dc1356e775bc98b9a80c0dbc617fe4c59cba`.
  `Invoke-KsipCalls.ps1 -Scenario all` passed browser audio and 6/6 Android
  scenarios, exit 0. Both transfer modes, foreground accept and decline,
  and both disconnected wake scenarios passed. Each wake had two grants
  in one second, both with the mobile Contact. No failed contact updates
  or registration warnings occurred. All 13 connections since the edge
  restart upgraded, including the preceding diagnostic run. Push accept
  received 105, zero and 107 packets across the three mute windows.
  FCM accepted two invite and two cancellation pushes. All three observed
  PBX re-INVITEs reached 200 and ACK. Asterisk ended with zero channels
  and zero active calls. This uses the adapted private client and isolated
  DSN. It does not demonstrate an unchanged production installation.
- Push owner, `98f47b1`, isolated Docker access wire suite on the verified
  `5457664` binary and guest, 20/20 passed, exit 0. A static-only 200
  after a valid mobile grant yielded 502 with no Contact or new push
  publication. The next valid refresh succeeded. No real wake was sent.
- Accounting owner and orchestrator, `a550e52`. Clean workspace formatting,
  strict Clippy and all-feature tests passed, 558 passed and 11 ignored.
  The CDR capacity probe and `sh lab/cdr/restart.sh` on that same archive
  exited 0. A clean shutdown allowed restart. A forced kill with an active
  dialog left a durable marker that blocked startup. An operator must
  reconcile uncertain calls. The marker cannot reconstruct lost records.

- Registrar owner and orchestrator, `6881adf`, `4310e93` and `546da83`.
  Clean `c88d8b4` passed formatting, strict workspace Clippy and 550 tests
  with 11 ignored, exit 0. At clean `546da83`, `docker build` produced
  non-root Alpine image `sha256:7fa9e9bb550ddeb9b2ac576929fd1322fd09cfe469e84824ca363e2dd27a815e`.
  With the validated location component
  `573944caf7b095759dadef96ea55d102575a38d2c3700f78f0f8f76c706f1a1b`,
  `sh lab/registrar-nat/run.sh` exited 0. A private Contact differed from
  the observed address. The lab authenticated a new source port, rejected
  replay from the original port and required fresh authentication there
  before the SIPp INVITE, ACK and BYE. Expiry and wrong-credential denials
  passed. The gate covers received-tuple routing under this opt-in profile.
  It did not traverse a physical NAT or test media. UDP flow proof is
  incompatible with persistent registration and WS profiles. The registrar
  owner also ran the existing strict-mode registered call lab, exit 0.
- Reference owner, frozen `5457664`. [Differential replay](../lab/reference/README.md)
  passed 5/5 checks on each proxy and both ordered CANCEL checks, exit 0.
  Strict comparison remained 3/4, exit 1. After the caller had cancelled,
  Kamailio parsed the 180 and created its downstream CANCEL without
  relaying the 180. KSIP relayed it. The original strict gate remains open.

- Orchestrator, frozen `5457664`. Linux Docker with 0xtlt Forge 0.2.2
  passed formatting, strict all-target Clippy and all-feature workspace tests
  using the commands below, exit 0, 534 passed and 11 ignored. The same
  gate on `c6f7c66` passed 525 with 11 ignored. The browser-edge build
  and `python3 scripts/access_server_wire.py` on the newer archive passed
  19/19, exit 0. This includes same-flow registration during an unanswered
  call and redacted reason counters for failed upstream registrations.
- Deferred owner and orchestrator, `3da49b5` and `5457664`.
  `KSIP_PARKING_TARGET_VOLUME=ksip-gate-482fdcf sh lab/parking/run.sh`
  built the guest and server from the combined archive. The isolated
  [parking gate](../lab/parking/README.md) passed 13/13, exit 0. It used
  real WS and UDP with a synthetic PBX and push service. Six sequential
  cancellations released their slots. A fifth concurrent wait was denied
  without a wake. Expiry, cancellation during authentication, late 200,
  ACK and BYE passed. This gate does not exercise policy reload.
- Accounting owner and orchestrator, `2df0bf5` integrated at `5457664`.
  The [CDR lab](../lab/cdr/README.md) server and validated proxy component
  were built from the same archive. The documented Compose probe, health
  and upstream checks passed, exit 0. Duplicate INVITE, ACK and BYE
  produced two distinct records for one dialog. Full storage rejected a
  new INVITE with 503 and accepted the active call's BYE. This credits
  the standalone synthetic UDP lifecycle integration and, separately,
  the local outbox recovery and deduplication tests. No external billing
  sink was tested. A crash between native lifecycle and enqueue can lose
  an event. The gap flag in this revision is volatile.
- Orchestrator, private `c6f7c66` diagnostic deployment. Browser audio
  passed and Android passed 5/6, exit 1. During push decline two immediate
  refreshes in the same second as their prior grant failed. Both times
  Asterisk logged an expiry update error, removed the dynamic contact,
  then sent 200 with only the parking contact. KSIP recorded an invalid
  commit both times. The decline eventually passed after reconnect.
  Push accept failed its idle-disconnect precondition. The PBX ended with
  zero channels. A temporary MariaDB table via the actual Asterisk ODBC
  driver returned row counts 0, 1, 0 for unchanged, changed and missing
  targets. With [OPTION 2](https://mariadb.com/docs/connectors/mariadb-connector-odbc/mariadb-connector-odbc-guide)
  those counts were 1, 1, 0. Only the ignored fixture and the dedicated
  test Asterisk DSN use the override. KSIP still requires a dynamic grant.

- Orchestrator, clean `3da49b5` archive. The browser-edge server build and
  the three Linux Docker Forge 0.2.2 gates below exited 0, 518 passed and
  11 ignored. The same gates at `95e4ae2` passed 515 tests with 11 ignored.
  The latter includes 121 passing native transaction tests. The bounded
  lifecycle stream reports confirmed and ended dialogs. On overflow a lost
  end event cannot be reconstructed from a snapshot of active dialogs.
  `e433568` retains the relay branch on media work and dialog cleanup.
- Host owner, [signed reload](adr/signed-reload.md) at `dcd3759`.
  On the isolated `7adea67` archive plus the scoped changes, a real server
  accepted signed generation 2 and kept the first transaction pinned.
  Reauthorizing generation 1's component bytes as generation 3 restored its
  behavior. Old generation 2 leases remained valid. The harness rejected
  invalid signatures, digests, worlds, grants, fallback requests, imports,
  components and stale sequences. Eight config, 13 runtime and four manager
  tests passed with strict Clippy, exit 0. Generation checks are process-local.
  Restart still loads bootstrap policy with no persisted generation counter.
- Orchestrator, private client correction on the existing `6330d2b` VPS
  release. Preserving the case of the WebSocket key in the ignored transport
  gave seven upgrades in seven attempts. Five of six scenarios passed, exit 1.
  Push accept registered successfully after wake but then received 502 on
  the next immediate registration. A separate `-Scenario 'push accept'`
  rerun passed, exit 0. The PBX challenged both registrations and returned
  200 to both Digest requests. Their dynamic grants were 59 seconds with
  a separate static parking Contact. Mute yielded zero received packets
  between counts of 97 and 129, and Asterisk finished with zero channels.
  This focused pass leaves the intermittent registration failure open.
  Ingress owner `7095c97` added failure categories and verified canonical
  and malformed key handling in 14 native tests and one host test.

## Deployed release evidence

- Orchestrator, clean `6330d2b` archive. Linux Docker Forge 0.2.2 formatting,
  strict all-target Clippy and all-feature workspace tests exited 0, 500
  passed and 11 ignored. The [access process lab](../lab/access-server/README.md)
  passed 15/15 on the same archive with networking disabled. Native UPDATE
  in `30f8a48` passed 110 transaction tests, including nine focused tests.
  The host adapter in `165d8ed` passed 19 access and nine call-path tests.
  Exact UPDATE duplicates returned the cached response, including on a
  tagged early dialog. Altered requests did not receive a second delivery.
  An initial WebSocket Contact with `ob` timed out on `596b1ab`. The
  regression in `6330d2b` checks that the browser can omit that flag in a
  subsequent reply after the narrowly scoped fix in `69aa5ec`.
- Orchestrator, private VPS release `6330d2b`, `Invoke-KsipCalls.ps1 -Scenario all`.
  Browser audio and all six Android scenarios passed again, exit 0. The
  three PBX-origin re-INVITEs each received 100, 200 and ACK, with no 408.
  The phone received the early UPDATE between 180 and 200 and returned 403.
  Its SIP library requires a confirmed session. KSIP relayed that response
  and Asterisk stopped retrying. The trace also contains 403 and 491 during
  simultaneous BYEs. Asterisk reported zero active calls and channels after
  the run. The app test pass does not establish successful UPDATE negotiation.
- WebSocket interoperability. In that run, the listener saw 16 connections,
  seven upgrades and nine invalid requests. The private Dart library's
  custom transport lowercases an already encoded WebSocket key. A separate
  Docker probe through the same tunnel upgraded 48/48 correctly encoded
  requests. In a controlled set of lowercased keys, all 16 with valid
  encoding upgraded and all 16 with invalid padding bits were closed.
  The upstream private checkout is unchanged. Subsequent Android runs use
  the original case of the key in the ignored copy. Server validation
  remains strict.
- Accounting owner, `2980fa6` and `22d9335`. Docker Forge
  `test -p ksip --lib outbox::` passed 17/17 with strict library Clippy.
  A child exited after durable ledger commit but before producer
  acknowledgment. Reopening and retrying the same event gave one record.
  The [local consumer](adr/cdr-delivery.md) has a fixed capacity and
  requires external reconciliation. Host wiring is a separate gate.

## Earlier component and device checks

- Host owner, [typed deployment lab](../lab/typed-conformance/README.md),
  `c15c48e` and `7adea67`. The clean `596b1ab` archive with the owned
  changes passed real Wasmtime and process tests, exit 0. Explicit grants
  allowed only the tested edits and relay. Missing grants denied them.
  Both cross-ABI directions, incompatible versions, forbidden imports and
  invalid configuration failed before bind. An old lease continued to pin
  its generation. The 13 runtime, seven configuration and four manager tests,
  strict Clippy and formatting passed. The typed group covers incoming
  request and relay on one trusted UDP proxy. It does not cover typed
  services, response routing, tenant resources, SDK migration or signed
  reload. Legacy Rust embedders now use `Generation::legacy_runtime()`
  instead of the former public runtime field.

- Orchestrator, clean `596b1ab` release on the new VPS stack. The private
  `Invoke-KsipCalls.ps1 -Scenario all` run passed browser audio and **6/6**
  headless Android calls in one run, exit 0. Both transfers, push decline
  and accept, and foreground decline and accept passed signaling checks.
  The push accept leg received 96, zero and 95 audio packets across unmuted,
  muted and restored windows. Remote power was 0.02321, zero and 0.02321.
  FCM accepted two invitation and two cancellation pushes. Asterisk showed
  zero active channels and calls afterward. The caller-identity adaptation
  and full accessibility snapshot described below remain in the private
  copy. Test-only diagnostics recorded SIP metadata and the runner refreshed
  the short-lived credential snapshot during the suite.
  This earns the app scenario group. It does not close the separate SIP
  defects. The prior WebSocket failure did not recur (6 upgrades from 6
  connections). Asterisk ACK stopped the 408 retransmission after BYE, but
  browser re-INVITE 200 responses still failed to reach the PBX on the
  original caller leg. The wire also showed a bodyless UPDATE with no reply.
- Orchestrator, clean `596b1ab` archive. The same three Docker Forge gates
  below exited 0, 478 passed and 11 ignored. Access owner `50c60e3`
  passed 19 access tests and 13 process cases, including rapid NOTIFY
  replay after a terminating NOTIFY. Ingress owner `9280be5` and `596b1ab`
  passed 11 native tests and four host checks, including listener isolation,
  fragmented upgrades, change suppression and final WSS counts.
- Media owner, `19616a0` and `888b4cc`. One worker and a single shared
  session limit now cover branch and ordinary media control. The branch
  fence rejects further negotiation during uncertain cleanup. Eight host
  tests and ten library tests passed, with two relay tests ignored. The
  SIP engine still refuses media-enabled forks.

## Earlier checks on the same scenarios

- Orchestrator, clean `5788723` image on the isolated VPS. The private
  `Invoke-KsipCalls.ps1 -Scenario all` run passed browser audio and four of
  six Android scenarios, exit 1. Both transfers passed their signaling and
  audio assertions. The attended call sent a hold ACK, connected the
  consultation leg and verified mute on both legs. Caller and target each
  received zero packets during mute and 105 and 113 respectively after
  unmute. Push reject and foreground accept passed. FCM accepted the wake
  for push accept, but repeated incomplete WebSocket upgrades prevented
  the device from answering. Foreground reject then timed out waiting for
  readiness. Asterisk reported zero active channels after the run.
  Repeated UPDATE requests, a conflicting NOTIFY reply and transaction ACK
  loss remain visible in this trace. Transfer source gets credit, while
  acceptance awaits a complete run with teardown checks.
- Access owner, `651acfa`. A process test reproduced the wrong handling
  of ACK after BYE. All 12 isolated wire cases passed with native transaction
  lookup before alias restoration. An unmatched branch still caused
  retransmission. The correct ACK stopped it. Strict binary Clippy passed.
- Browser owner, clean `5788723` image. The isolated Docker browser lab
  passed all nine cases, exit 0, including WS/WSS SIP.js registration,
  two-way audio, mute, Asterisk answer before second leg, forwarding, DND,
  both transfers and unauthorized destination denial. The same image
  passed 20 of 20 SIPp health and parser checks. This lab permits media
  directly to Asterisk. It does not certify WebRTC through RTPengine.
- Services owner, clean `5788723`. Twelve of twelve named-service SIP cases
  passed and upstream SIPp exited 0. REST, PostgreSQL and MariaDB adapters
  enforced allow and deny decisions. The two database roles rejected writes.
  Both adapters returned 503 with no completed SELECT during a real database
  outage. Each allowed call generated a single upstream INVITE branch.
- SDK owner, clean `5788723` in Docker. Rust and Go policy components passed
  Wasmtime conformance and 42 of 42 SIPp routing checks. The C# guest passed
  seven packaged SIPp cases with its clock capability enabled. The default
  strict profile rejected the clock import as expected. No acceptance
  credit for typed 0.2 follows from these legacy component tests.

- Orchestrator, clean `5788723` archive. In Linux Docker, `forge fmt --all -- --check`,
  `forge clippy --locked --offline --workspace --all-targets --all-features -- -D warnings`
  and `forge test --locked --offline --workspace --all-features --quiet` all
  exited 0 with 467 tests passed and 11 ignored. A prior check on `9f4498f`
  stopped on module ordering. The correction in `b0af437` passed all three
  gates with 465 tests passed and 11 ignored.
- Registrar owner, [durable UDP gate](../lab/registrar/README.md), `97fc8c9`.
  The real process withheld success on injected disk failure, rejected
  a mismatched generation, and recovered a direct UDP registration after
  restart with the correct independent fence. Replay did not generate a
  second write. The process gate, 31 registration, three storage and 34
  config tests passed. The P2 recovery credit covers approved direct UDP
  bindings and fresh authenticated device reconnection. Flow authority does
  not survive restart. An operator must provide the trusted generation.
  NAT, external fencing and power-loss recovery remain open.
- Media owner, [SIP and RTPengine](../lab/media/P1_SIP.md), `9f4498f`.
  The clean `83d3d71` release, Asterisk and RTPengine passed six checks
  in isolated Docker, exit 0. The probe received three PCMU echo packets.
  Both relay inputs counted three packets. Downstream signaling confirmed
  ACK, BYE and 200, busy and cancellation. Failed sessions were removed
  after 32.36 and 32.28 seconds. The owner ran the commands individually
  and syntax-checked the wrapper. The branch coordinator in `08d1809`
  passed six focused tests. Media-enabled proxy forks are still denied.
- Access owner, `5788723`. Eighteen call and eight adapter tests passed.
  Initial native dialogs retain the actual Contact and expose a proxy alias
  at egress. Same-flow proof updates require matching identity and device.
  The live browser preamble still timed out on a PBX-origin re-INVITE
  after BYE. The server rejected the subsequent non-2xx ACK.
- Access owner, [process wire lab](../lab/access-server/README.md),
  `1a7430b` against the frozen `5788723` server. All 11 scenarios passed
  in network-isolated Linux Docker, exit 0. Both directions of hold and
  resume preserved SDP, contact routing, tags, CSeq, ACK and BYE. The
  fixture uses synthetic endpoints and cannot certify client media.

## Earlier runs

The following entries describe the named revisions at the time of each run.
Later results supersede earlier limits only for the same tested profile.

- Orchestrator, clean `83d3d71` archive. Docker Forge formatting, all-target
  strict Clippy and all-feature workspace tests exited 0. Of the test cases,
  453 passed and ten were ignored. The non-root Alpine release used the
  browser-edge feature and the real Wasmtime policy component.
- private service and Android runner, `83d3d71`. The full `all` run
  exited 1 with **five of six** scenarios passing. Foreground accept/reject,
  push accept/reject and unattended transfer passed. Both pushed calls
  started after the activity paused and its idle SIP socket closed.
  Firebase accepted both invite and cancel events. Android registered
  again and the parked leg reached the phone. The caller received 486 on
  each decline. The runner checked decoded audio, mute and unmute on
  accepted calls, including the transferred browser bridge. Remote audio
  power fell from 0.0232 to zero during mute and recovered on unmute.
  This supports the wait and late-branch groups. Failure races and the full
  push cancellation matrix remain open. Asterisk provided WebRTC media.
- Fixture limits. The ignored Android copy uses the SIP peer extension
  while the initial contact placeholder is visible. The test runner reads
  full accessibility nodes to identify the caller and native controls.
  The source private repository and media thresholds are unchanged.
  The isolated gateway uses a replacement, read-only credential for the
  same Firebase project and service account. The prior key was rejected.
  The credential and captures stay outside Git. KSIP now retains the
  tenant-qualified mobile address on both binding and wake operations.
- Transfer owner, `f1c9660`. Seventeen focused tests passed. The profile
  only grants REFER within one configured tenant, to allowed numeric users.
  Attended Replaces must match a live consultation on the same flow.
  On the device, attended transfer stalled before consultation. Asterisk
  repeatedly returned 200 to the hold re-INVITE without receiving ACK.
  A subsequent focused run stopped earlier during WS registration.
- Dispatch owner, [two-Asterisk lab](../lab/dispatch-asterisk/README.md)
  in `99589cb` passed the no-ambiguous-retry gate against `f5d477c`.
  The tightened [synthetic harness](../lab/dispatch-health/README.md)
  initially failed during health convergence and passed after `97da84c`
  waited for thresholds before starting a new recovery call.
- Cluster owner, [two-process gate](../lab/cluster/README.md) at `421accd`.
  `forge test --offline --locked -p ksip --test cluster_process -- --test-threads=1`
  exited 0 in Docker with networking disabled. Two test functions ran,
  including a child entry point. The lab verified gap recovery, authenticated
  events, restart fencing and duplicate suppression. The peer protocol,
  authority and simulated flow liveness are fixtures, so this does not
  qualify the distributed SIP deployment.
- Orchestrator, clean `f5d477c` archive in Linux Docker. Forge v0.2.2
  formatting, strict workspace Clippy and all-feature tests below exited 0.
  439 tests passed and eight were ignored. This includes the dispatcher,
  ownership, registrar snapshot and host integration. The outbox, SIP
  transfers and extended fork lab came later.
- Host and bindings owners, `e23ad82`, `2f6af00`, `61a5ea1`. The
  [deployment gate](../lab/host-conformance/README.md) passed with a real
  Wasmtime component, including trap isolation, rejected deployment and
  active lease retention. The runtime suite passed 13/13. A new build of
  the component from `f5d477c` matched the fixture byte for byte.
  The guest-to-native test and `scripts/edited_relay_wire.py` passed on a
  clean server with Docker networking disabled, including the stronger
  `37d9a64` source check. Verified opt-in changes to a same-user URI,
  bounded policy trace and removal headers, denial, retransmission,
  CANCEL and ACK. All commands exited 0. Typed 0.2 events remain outside
  this 0.1 deployment acceptance.
- Dispatch owner, `f5d477c`. [Synthetic drain](../lab/dispatch-health/README.md)
  kept the pending INVITE pinned during drain, selected the second target
  and returned 503 when both were down. The two-Asterisk Docker lab ran
  twice on a clean release image, each with seven INVITE 200 responses,
  seven ACK sends and seven BYE 200 responses. Draining A preserved its
  established dialog, new calls reached B, and A returned after restart.
  No RTP was measured in this lab.
- Media owner, `712f342` and `9dacb39`. [RTP flow gate](../lab/media/RTP_FLOW.md)
  ran twice with a real RTPengine, exit 0, 3/3 tests. PCMA and PCMU passed
  in both directions. After deleting a losing branch, the winner forwarded
  50 packets each way and the loser forwarded zero. Final query confirmed
  removal. These are native branch-control tests with synthetic endpoints
  and a role-reversed late offer. Live SIP fork, ACK answer, browser ICE,
  SRTP and decoded audio through RTPengine remain unverified.
- Registrar owner, `07ce50d`. Forge registrar tests passed 23/23 including
  six snapshot tests. Recovery skips dead transport proofs. Server restart
  acceptance requires host storage and an independent generation fence.
- Cluster and outbox owners, `b828019` and `bb2ebe0`. Six cluster tests and
  eight outbox tests passed in Docker, exit 0. Node epochs, transaction
  ownership and revision checks are in memory. The file-backed outbox
  redelivers an uncertain acknowledgment under the same event ID. No
  cross-process broker, durable fencing authority or production CDR sink
  has passed acceptance.
- private edge, `04dbdce`. The orchestrator's Docker Forge workspace
  gate passed 426 tests, seven ignored. The permanent address now rings a
  unique authenticated foreground phone. The live trace shows 180 and
  matching CANCEL, 487 and ACK on both legs. All six scenarios in the
  first complete Android run failed. Android showed the contact-loading
  placeholder and the runner could not identify the caller. Firebase
  accepted two invite pushes after refreshing the isolated gateway's key,
  but neither produced an observed wake. The parked requests timed out.
  No acceptance credit for those calls. Follow-up `2ef603a` limits 480
  replies for unconfigured mobile forks to the verified PBX and a known
  tenant, with three host tests and strict Clippy passing.
- Orchestrator, clean archive `a60d96a`. The three Forge commands below passed
  with exit 0, 415 tests passed and six ignored. The focused Docker suite
  `forge test --offline --locked -p ksip --features browser-edge --test ws_upstream`
  passed one integration test. The registration unit suite passed 20 tests.
  The host accepts one exact permanent parking Contact for the configured
  mobile identity and still validates the live grant against the forwarded
  address and remaining authorization lifetime. No static Contact is exposed.
- Ingress owner, [isolated stress gate](../lab/p0-stress/README.md), `9eb89f9`
  with wrapper fix `d4ee48e`. `sh lab/p0-stress/run.sh` exited 0 in Git Bash.
  All 64 malformed inputs, 20 independent probes and post-overload recovery
  passed. Single-source and 48-source phases attempted 30,000 and 24,000 UDP
  sends over five and four seconds. Observed RSS rose from 9,028 to 9,120 KiB.
  Acceptance covers deterministic mutation and overload at the real UDP
  listener. It excludes production capacity, long soaks and transaction load.
- Access lab owner, [wire scenarios](../lab/access-server/README.md) at
  `3dd9a33` with clean server and component from `61b2c64`, exit 0, 9/9.
  The real listener processed Digest registration, authorization, flow
  replacement and INVITE through BYE. Introspection and PBX were synthetic.
- Deferred and push owners, `3acc602`, `e49a6f7`, `efa4871`. Reviewed host
  routing to a single inactive device, cancellation authorization and the
  bounded, persistent pre-send journal. The push suite passed 26 tests.
  A claim prevents blind replay after uncertainty. Gateway and device
  delivery, restart recovery and parked call completion remain separate gates.
- Reference owner, `a586e56`. Docker SIPp passed 5/5 for each proxy.
  The two-leg CANCEL checker passed 2/2 and its regressions passed 10/10,
  exit 0. Strict comparison still exited 1 with 3/4 matching. Both upstream
  captures had 180 before CANCEL. Only KSIP's caller saw the 180.
  Both legs acknowledged 487. The build used a changing checkout.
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
  PBX challenge. A caller-only hangup probe using the private peer harness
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
