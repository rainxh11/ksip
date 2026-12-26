# Reference signaling lab

## Migration and strict comparison

Run on a Linux Docker host from the repository root. Both modes preserve
the unchanged `compare.py` output in `compare.log` and record both verdicts
in `outcome.txt`. The project owner [approved one early-CANCEL
difference](../../docs/adr/early-cancel.md) on 2026-12-26.

| Command | Expected result for that exact difference |
|---|---|
| `sh lab/reference/run.sh` | Exit 0, 4/4 migration cases accepted including one approved exception |
| `sh lab/reference/run.sh --strict` | Exit 1, 3/4 strict matches, early CANCEL differs |

In both modes the strict result remains `strict_comparison=FAIL` and
`comparison=1` when KSIP forwards the extra 180. Only a validated
`migration_decision=approved-early-cancel` can accept that mismatch.
The independent [migration gate](migration_gate.py) checks the package
and embedded configuration from the actual reference image, reviewed
fixture hashes, probe results, logs and captures. It requires 200 CANCEL,
exactly one additional KSIP 180 INVITE, then 487 INVITE. All unaffected
cases and cancellation after observed ringing must match. Missing or
altered evidence fails the run. An updated reference or scenario needs
review before changing the baseline hashes. Preserve the entire output
directory, including `migration-input.json` and `migration-gate.log`.

## Reusing a local release and component

The default `sh lab/reference/run.sh` still builds the KSIP release, Rust
SDK toolchain and proxy component from the checkout. To repeat the
comparison against an existing local release and component, set both inputs:

```sh
KSIP_REFERENCE_SERVER_IMAGE=ksip:routes-3b39a59 \
KSIP_REFERENCE_COMPONENT="$(pwd)/artifacts/proxy.wasm" \
sh lab/reference/run.sh
```

The image must already exist locally under `ksip:<tag>` and contain the
non-root Alpine release with `/usr/local/bin/ksip`. The runner resolves its
image ID once and checks its Alpine version, executable and effective UID
without starting the SIP server. The component path must be absolute and
readable. The runner copies it once into the unique output directory,
validates that copy once with the existing local `ksip-rust-sdk:0.1.0`, and
mounts it read-only. Supplying only one input retains the default build for
the other input. Supplying both skips all KSIP and SDK builds; the minimal
source tree needs only `lab/reference`, `lab/faults` and the supplied component.

The original package-pinned Kamailio Dockerfile, configuration and SIPp
fixtures remain unchanged. The runner builds that reference and builds the
original pinned probe once. Both wire suites use the same probe image ID
for the upstream, alternate, capture and caller roles. The validator tests
and every comparison gate also use that exact probe image ID and one
snapshot of the validator sources. Both builds and Compose use the frozen
`lab/reference` and `lab/faults` copies retained in the output directory.
Compose starts with `--no-build --pull
never`; direct container runs also use `--pull=never`, and image builds use
`--pull=false`. Reused release and SDK images must be present locally;
the reference/probe builds still require their existing pinned base and
package build inputs. No candidate or SDK pull is used as a fallback.

This path also supports a Linux `docker:29-cli` container using the daemon
socket. Keep the existing bind-mount convention: the source and artifact
paths must be visible to the daemon under the same absolute paths used by
the runner, for example Docker Desktop's `/run/desktop/mnt/host/d/...` paths.
No Rust source tree or root Dockerfile is needed when both reuse inputs are
provided.

Each output directory retains `inputs.txt` with the actual candidate,
reference, probe and SDK image IDs and component SHA-256; `source-sha256.txt`
with validator and reference build-input hashes; the copied component and
lab sources; both sides' Compose/container logs and original wire
artifacts; individual validator/gate logs; and `outcome.txt` with each exact
exit code and the overall result. Code 125 in `outcome.txt` means that step
was not reached. The bounded diagnosis remains separate and cannot turn a
strict mismatch into success. The cleanup trap runs on failures and signals,
removes the unique project's containers/network and per-run image tags, and
preserves supplied releases, shared toolchains and evidence. Cleanup failure
also prevents success.

## Reproducing the early cancellation difference

The complete `sh lab/reference/run.sh` ran in Linux Docker from a clean
archive of `5adc3ee` without a pre-existing artifacts directory. Loading
`tm` first removed the reference startup error. Both probes passed all
five original checks, and the added after-ringing case passed on both
systems. The relay delay for that case was 0.237 ms on Kamailio and 0.218 ms
on KSIP. The original comparison still exited 1 with three matching cases
and the early-CANCEL difference. KSIP forwarded that 180 in 0.316 ms.

On a strict mismatch the wrapper now also runs
`early_cancel_difference.py`. It checks probe results, client logs and
both packet captures for each system. Only the exact expected sequence
with a single extra 180 in KSIP and three matching unaffected cases yields
diagnostic exit 0. Strict mode still returns failure on that mismatch.
The migration decision requires independent verification of the evidence.

## Additional cancellation after observed ringing

The original early-CANCEL scenario, strict four-trace `compare.py`, and
KSIP early-provisional assertion remain required and unchanged. A separate
`cancel-observed` scenario now waits until the caller actually receives 180
before sending CANCEL. This is additional coverage for SIP-04 in the
replacement test plan, not a replacement for the early-CANCEL difference
or acceptance of general reference equivalence. No native server behavior
or reference routing configuration is changed.

Both systems use the same caller logic and the exact existing SIPp
`cancel.xml` peer, including its 1,500 ms provisional delay. The reference
peer controller permits the separate scenario name only when the reference
image supplies that XML, so its SIPp logs do not overwrite the original
case and the original fault image keeps its scenario set. The caller uses receipt of the matching 180
as its barrier rather than an estimated sleep. Its CANCEL retains the
original INVITE URI, To, From, Call-ID, CSeq number and Via branch. It waits
for both transaction finals and sends ACK for the INVITE 487. Every peer
run must also exit successfully after observing the downstream ACK.

`observed_cancel_gate.py` independently reconstructs both PCAP legs. It
requires peer 180, caller 180, caller CANCEL and downstream CANCEL in that
order; correlates transaction identities and preserves provisional tags,
Contact and body; checks both finals and ACKs; and compares caller capture
semantics with the UAC log. It requires the ordered non-100 responses
`180 INVITE, 200 CANCEL, 487 INVITE` on each system and strictly compares
both normalized traces. Its normalization retains the existing comparator's
rules: remove 100 Trying and repeated method/status pairs, preserve order.
It also requires both captured caller INVITE/CANCEL inputs to match after
normalizing only the per-run Call-ID and Via branch.
The 500 ms forwarding bound is the same local regression bound as the
early-provisional gate. The captures must share a host clock.

`run.sh` builds the reference probe with this extra driver, executes it
after the unchanged four-scenario suite on each system, runs its focused
positive and negative regression tests in Docker, and reports
`observed_cancel` separately. Both modes require this check to pass.
The new artifacts per side are
`cancel-observed-client.log`, `cancel-observed-result.json`,
`uas-cancel-observed.log` and `uas-cancel-observed-messages.log`; both cases
share the independently captured `client.pcap` and `upstream.pcap`.
The additional driver and gate have no accepted execution evidence until
the orchestrator runs the Linux Docker checks and both fresh wire suites.

## Cancellation window recheck at `9021549`

After bounding downstream CANCEL lifetimes, both SIPp probes passed
5/5 and the transaction and provisional gates passed. The observed
forwarding delay for 180 was 0.212 ms. The strict comparison still
exited 1 with three matching traces out of four. The reference suppressed
the 180 between its CANCEL 200 and INVITE 487. The timeout probe saw
one branch with seven KSIP INVITEs and eleven reference INVITEs.
This differential covers a different failure mode from the
[missing INVITE final](../../docs/adr/transaction.md#downstream-cancellation-lifetime).

## Clean comparison at `26a155c`

The individual Linux Docker build, Compose and validation commands ran
against a Git archive with the validated proxy guest. Both SIPp probes
passed 5/5 checks. The strict comparator returned 1. Retransmission,
successful-answer race and timeout matched. For early CANCEL both peers
returned 200 for CANCEL and 487 for INVITE. Only KSIP forwarded the
intervening 180. The independent transaction checks passed for both
captures and the KSIP provisional check passed with 0.563 ms maximum
observed forwarding delay. The timeout case produced one logical branch
on each server, with seven KSIP and eleven reference INVITE datagrams.
This strict mismatch remains visible after migration approval. The
comparison does not establish general protocol equivalence.

## Method and previous observations

This is a synthetic, isolated differential experiment, not a parity or production-readiness gate. It runs the existing `lab/faults` SIPp UAS, UAC driver and packet-capture assertions against a package-pinned Kamailio 6.0.1 reference and a real KSIP image built from the checkout using the root multistage Dockerfile and Forge 0.2.2. The `proxy-lab` component is built with the existing pinned SDK image and validated with wasm-tools. The local CANCEL fixture accepts a legal extra Via parameter added by Kamailio; the remainder of the fault harness is reused unchanged.

On a Linux Docker host, from the repository root, run `sh lab/reference/run.sh`. It builds both images and the fixture, uses a unique Compose project and fresh artifact directory, runs the two systems sequentially, compares traces, returns nonzero if any required scenario or comparison fails, and cleans its own containers and network. It prints the artifact directory. This lab uses the fixed internal subnet `172.29.84.0/24`; do not run it concurrently with `lab/faults` or another lab using that subnet. No SIP port is published. The reference route allows only the synthetic peer addresses and exists solely inside this network. It is not a production configuration.

Readiness sends local OPTIONS. The four SIPp scenarios test duplicate INVITEs, early CANCEL followed by 180 and 487, a CANCEL racing a successful INVITE with ACK and BYE, and upstream timeout. The existing probe checks one logical downstream INVITE branch, specific response ordering and SIPp exit status (except intentional timeout). PCAP, sanitized synthetic SIP logs, results JSON and JUnit are in the printed artifact directory. The comparator removes volatile headers, retransmitted response duplicates and 100 Trying, and compares the ordered remaining response method/status pairs. A difference returns a failure; this does not establish that either behavior violates a standard. Timer durations and retransmission counts are not normalized into parity claims.

Observed on 2026-12-26, with a KSIP image built from the then-current shared checkout and a freshly rebuilt, validated proxy fixture: each side passed 5/5 individual checks. Three of four compared traces matched. In early cancellation, Kamailio delivered `200 CANCEL, 487 INVITE`, while KSIP delivered `200 CANCEL, 180 INVITE, 487 INVITE`; the comparison failed as designed. Both forwarded exactly one logical downstream branch. In the timeout case the captured reference sent 11 INVITE datagrams and KSIP sent 7, also one branch each. These are observed differences, not an assessment of RFC compliance.

This lab does not prove malformed-input safety, transaction cleanup, media, TLS, security policy equivalence, Asterisk interop, or all phase P0 gates. The SIPp fixture is a controlled peer rather than Asterisk. The candidate image represented the source snapshot taken when the build began, while other work continued in the shared checkout; rerun against the intended reviewed commit for durable acceptance evidence.

For that observation the locally built candidate image ID was `sha256:ce61b6e784cb62a672a0a7884869c1b411b307e4381e9818fa2d9577d729b29a`; the reference image ID was `sha256:08bc472c98669884ea0c4ba5d51f55c08e72a0791567e61ed7c2a8adef96a7f7`; the component SHA-256 was `d68d8e0d15bbdd1be3aa5e7460c17da17d4018d72989c468b958386478c7a729`. The checkout HEAD was `c2ff7ab3c5e220c99060a38ec88ed49d28b7f005`, with concurrently changing uncommitted source; image ID identifies the tested binary but does not make its source snapshot reproducible. Retest a clean commit before treating it as a stable source baseline.

RFC 3261 [section 9.2](https://www.rfc-editor.org/rfc/rfc3261#section-9.2) treats the CANCEL response independently from the INVITE response. [Section 16.7](https://www.rfc-editor.org/rfc/rfc3261#section-16.7) specifies forwarding non-100 provisional responses until a final response has been sent on the relevant server transaction. A 200 to CANCEL is not itself a final response to INVITE. Consequently, the observed 180 difference is not by itself evidence that KSIP is incorrect; investigate the INVITE transaction state and actual packet order before changing protocol behavior.

The separate `cancel_gate.py` reconstructs the INVITE and CANCEL transactions from both the caller-side and upstream PCAPs. It checks Call-ID, CSeq number and Via branch correlation, requires the caller's INVITE, CANCEL, 200 to CANCEL, 487 to INVITE and ACK, and checks the downstream sequence INVITE, 180, CANCEL, 200 to CANCEL, 487 and ACK. It permits either ordering of the independent 200 CANCEL and 487 INVITE responses at the caller. It rejects provisional responses after the INVITE final, missing ACKs, unexpected final responses, changed transaction branches and out-of-order downstream messages. The probe captures caller traffic with `NET_RAW`; no ports are published. A 200 to CANCEL is not an INVITE final, and the downstream proxy ACK and caller ACK are separately observed. The strict response comparator is unchanged and remains a required, independently reported failure when traces differ. `run.sh` runs the focused negative regression tests, both wire suites and both gates.

For the fresh 2026-12-26 reference run, the controlled peer sent 180 before receiving CANCEL, but the caller-side capture contained no 180; it observed INVITE, 100, CANCEL, 200 CANCEL, 487 INVITE and ACK. Upstream capture observed INVITE, 180, CANCEL, 200 CANCEL, 487 INVITE and ACK. The caller capture reported zero kernel drops. This establishes the observed difference at those interfaces; it does not prove the reference proxy's internal reason or settle RFC conformance.

The fresh KSIP/reference run used a Forge-built candidate image `sha256:ab27567682b158f75af521b6c85acd7bb8c17fdc221063fe05ee077fca826398` and a freshly built, wasm-tools-validated proxy component SHA-256 `d68d8e0d15bbdd1be3aa5e7460c17da17d4018d72989c468b958386478c7a729`. Both SIPp suites passed 5/5 checks, and the separate transaction gate passed for both captures. The strict differential still failed: 3/4 normalized traces matched and the cancellation 180 remained different. Both caller-side captures reported zero kernel drops. The focused validator regression suite passed 10 tests. These are isolated-peer results, not the complete P0 acceptance gate. Source changed concurrently in the shared checkout, so the image ID identifies the tested binary; rerun from a clean committed tree for durable reproducibility.

## Frozen 5457664 investigation

On 2026-12-26 the individual gate steps were rerun against a clean `git archive` of `545766490014ff92f8dc6ef3233dfd6204498718` (archive SHA-256 `215dc27e4148c386be4d07003fcd63c06b12cab1e6f07fc13530a87305d047dc`). The candidate was built with the root Dockerfile and Forge 0.2.2 as image `sha256:be7abccd06facabd36f7b3c78a718d12762842c7cfdbc00136b22ed6441eeb40`; the package-pinned Kamailio image was `sha256:dd9cb84aff45fea30a95703ca51689dea489c10feb1b956ef6cacc1b09a1d388`. The validated proxy component had SHA-256 `d68d8e0d15bbdd1be3aa5e7460c17da17d4018d72989c468b958386478c7a729`: it was built from `5788723`, and `git diff --name-only 5788723 5457664 -- sdks/rust wit` was empty. The services ran sequentially in a uniquely named isolated Compose project. To inspect the reference, a mounted copy of its configuration changed only `debug=2` to `debug=3`; the routing and comparator were unchanged. This was a manual execution of the gate steps, not an execution of `run.sh` itself.

| Step | Exit | Result |
|---|---:|---|
| `python3 -B -m unittest -v test_cancel_gate` | 0 | 10/10 focused validator tests passed. |
| Reference and candidate Compose probes | 0 each | 5/5 scenarios passed per side. |
| `cancel_gate.py` | 0 | Both ordered caller and downstream transaction reconstructions passed; both caller captures reported zero kernel drops. |
| Unchanged `compare.py` | 1 | Three of four normalized traces matched; cancellation retained the extra candidate 180. The strict comparison remains **failed**. |

The fixture sends the caller CANCEL 200 ms after the INVITE, before the controlled peer's delayed 180. Diagnostic logs show that Kamailio parsed both Via hops from the 180 and matched it to the active INVITE transaction. Its transaction module then recorded that it created the pending branch CANCEL, sent that CANCEL downstream, and returned from reply processing without a 180 relay decision. The caller-side capture also contains no 180. The candidate forwarded the 180 before the INVITE 487. This localizes the difference to the reference's pending-CANCEL processing rather than a malformed combined Via; it does not establish that the candidate violates SIP. No fixture or server behavior was changed to make the traces agree. The synthetic PCAPs and diagnostic output were retained in the private run artifact directory and are not committed.

## Independent KSIP provisional assertion

[RFC 3261 section 16.7 step 5](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7) requires a proxy to forward a non-100 provisional immediately until an INVITE server transaction has sent its final response. A 200 response to CANCEL is a separate transaction and does not itself finalize the INVITE. `provisional_gate.py` independently checks the KSIP early-CANCEL case in both packet captures: the caller CANCEL and its 200 precede the forwarded 180; the controlled peer's matching 180 arrives before it is forwarded; the forwarded response retains the Call-ID, CSeq, branch correlation, From, To tag, Contact and body; and the caller receives it before the INVITE final. It pairs repeated eligible 180s rather than deduplicating them. The gate rejects initial or repeated provisional responses forwarded after the caller-side INVITE final and rejects forwarding a late provisional received after the downstream INVITE final. The 500 ms maximum cross-capture delay is a local regression threshold, not an RFC deadline. Both captures must use the same host clock. This one synthetic trace cannot establish general SIP conformance or timing under load.

Replay of the frozen `5457664` captures in the existing Linux Docker probe image passed the KSIP-specific gate (exit 0, measured maximum 0.324 ms). The retained Kamailio capture failed the same assertion as an intentional negative control (exit 1: no caller-side 180). The original ordered `cancel_gate.py` still passed both captures (exit 0); `compare.py` was unchanged and still exited 1 for the strict cancellation mismatch. Docker fixture tests passed 23/23, including missing, delayed, mismatched and repeated provisionals, late arrivals around final responses, and PCAP byte order and timestamp resolution. `run.sh` now reports the KSIP assertion separately and requires it as well as the original strict comparison. This historical run predates the approved exception. The independent KSIP provisional assertion remains mandatory.
