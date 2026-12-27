# Linked managed HTTPS and registration lab

The rotation blue proxy invokes the real managed HTTPS guest for user 104.
A synthetic PBX receives its branch and re-originates the same Call-ID to a
separate loopback KSIP access-profile process. The parking harness then runs
pinned generation, registration after a winner, and two valid 2xx scenarios.
During the native wait the original INVITE is duplicated; provider counters
must show exactly one request. Native retransmission of the existing SIP branch
is permitted. The synthetic PBX completes the original leg with 486 and ACK;
it does not bridge media or propagate the access leg response to that leg.

Run from the repository root with the pinned KSIP images and offline registry.
The shared Forge target is read-only and must contain the browser-edge server.
The generation fixtures must exist under `.cache/homer/generations`. Ensure no
other lab uses the `172.29.77.0/24` subnet or the disposable target volume.

```powershell
docker run --rm --network none -v "${PWD}:/workspace:ro" -v ksip-registry:/cache/cargo -v ksip-io-registration-target:/cache/forge-target -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target -e CARGO_BUILD_JOBS=2 -w /workspace ksip-rust-sdk:0.1.0 sh lab/external-services/build-guest.sh managed
./lab/external-services/sip/registration/run.ps1
docker volume rm ksip-io-registration-target
```

The runner deletes its Compose project and generated test credentials. The
separate volume is removed only after the last dependent check.

## Evidence and limitations

On 2026-12-27 the guest build and component validation exited 0. The Compose
configuration check and the linked run exited 0. Three scenarios passed:
pinned policy across a signed reload, no new fork after a winner, and two
valid 2xx dialogs with separate ACK and BYE. Each saw one managed HTTPS request
with a duplicate INVITE during the registration wait, followed by a 486 and
ACK on the original leg. All accounts and network traffic were synthetic.

The instrumented repeat exited 0. During each registration wait the proxy
reported exactly two new guest sessions (initial and resumed), zero live
sessions and zero active operations. The duplicate INVITE did not change
these counts. The runtime drops each session's resource table before
releasing its gauge. Guest TCP handles live in that table. The managed
HTTPS pool belongs to the host and may stay open between calls.

The two profiles run in separate processes. This exercise covers the
signaling handoff through a synthetic PBX. It does not establish media
interop, shared-process access to external services or cluster failover.
