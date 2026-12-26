# Real-process offline parking gate

Run from a clean checkout on a Docker-capable host:

```sh
sh lab/parking/run.sh
```

By default the runner builds the current checkout's real server with `forge build --offline --locked -p ksip --features browser-edge --bin ksip` in `ksip-dev:0.2.2`. It also builds and validates the existing `lab/ws-upstream-policy` component in `ksip-rust-sdk:0.1.0`. Both builds and the test run use Docker `--network none`; Rust dependency caches and the two KSIP images must already be available. The checkout is mounted read-only, the small guest fixture is copied to the container's temporary directory, and generated artifacts go to Docker volumes. No host ports are published.

The default Forge target volume is `ksip-parking-target`; set `KSIP_PARKING_TARGET_VOLUME` to reuse another existing KSIP target. The guest cache defaults to `ksip-access-server-guest` and can be changed with `KSIP_PARKING_GUEST_VOLUME`. No prebuilt server binary is required for the default workflow.

For an explicitly identified prebuilt server and component already in Docker volumes, set all of the following. Both digests are checked before the test starts; `KSIP_PARKING_PREBUILT_VOLUME` defaults to the configured target volume.

```sh
KSIP_PARKING_PREBUILT=1 \
KSIP_PARKING_TARGET_VOLUME=ksip-admit-target \
KSIP_PARKING_PREBUILT_VOLUME=ksip-admit-target \
KSIP_PARKING_BINARY=/cache/prebuilt/parking-3da49b5/ksip \
KSIP_PARKING_SHA256=75ec71904821782bf87aa085ec38c25ffd6c310944b10f253b02fc463a9324c4 \
KSIP_PARKING_COMPONENT=/cache/guest/access-server-policy.wasm \
KSIP_PARKING_COMPONENT_SHA256=2352b9dd3421ecae381b38ade63264960f98bdeeb5e637521309f1482f5aae47 \
sh lab/parking/run.sh
```

The fixture starts a real KSIP process with synthetic credentials, a loopback introspection endpoint, a loopback UDP PBX and a signed synthetic push gateway. It checks authenticated registration and committed binding publication, offline tagged 180 and push, duplicate INVITE and REGISTER, a different authenticated device, CANCEL before and during challenged registration, expiration at the 30-second boundary with a late REGISTER, a subsequent clean call, and CANCEL ordering when a late 200 wins. A successful parked call carries 200, ACK and BYE across real WebSocket and UDP sockets. The quota cases require six sequential canceled waits to reuse their slot immediately, then admit four simultaneous waits and reject a fifth without an extra push. Gateway request signatures are checked, every PBX response is matched by Call-ID and CSeq, and each completed parked call must have exactly one wake and one cancellation event. Runtime data and synthetic credentials are confined to a private temporary directory and removed on exit.

The earlier clean `6330d2b` process run exposed a quota defect: retained completed transactions were counted as active waits, causing a fifth sequential call to receive 503. Commit `3da49b5` limits per-tenant and per-AoR counters to live waits while retaining the separate total native-state capacity. Against its clean, digest-verified browser-edge binary and the component identified above, the prebuilt override passed **13 scenarios** in an isolated container. The guest build step was also verified separately; the default combined build-and-run path was not run for that evidence.

This is synthetic signaling evidence. It does not test an actual browser, Asterisk, RTP/media, WSS, persistence across process restart, distributed ownership, load limits beyond the focused per-AoR check, or production readiness. Gateway acceptance is not proof of device delivery. Rerun against the intended source and configuration before drawing conclusions about another build.

## Signed reload during parked calls

`sh lab/parking/run-reload.sh` builds the current server and four legacy and fourteen typed policy components using the same offline Docker images and configurable target and guest volumes. The reload suite uses the allow and deny pair. It starts a separate synthetic access fixture with a temporary signing key, then exercises signed generation changes while native INVITEs wait for registration. The fixture checks a deny generation, rejection of a stale candidate, a subsequent allow generation, retransmission, cancellation, reconnect and successful late branch teardown. It also waits for the old generation retirement records after native state drains. The test uses loopback only and deletes its temporary credentials and key on exit.

The current host makes a second legacy `on-request` call on resume. The [access decision](../../docs/adr/upstream-access.md#authorization-after-a-mobile-wake) describes the required grants. The separate resume gate distinguishes that check from simply remembering the initial offline decision.

An isolated run on the shared working tree after access generation commits `10925e5`, `ed6e1d5`, `4c4585d` and `13787f5` passed **6 scenarios**. The built server SHA-256 was `70fa3c9fbb5e7ea82e200cc9cb12c9e238eec247149451bd899cfb7b69c2923b`; concurrent unrelated checkout edits mean this is not clean-commit acceptance evidence. The two guest components had SHA-256 digests `d80960a1b4999bc321c14b5ba35a015d8262863a2760595a7d5b2c5ec1ef7cf4` (allow) and `3fc4bd2ed3c4b93c4e5b05f289ee2bc43dd9f89cfc72c906f63a0f3018bb08ae` (deny).

## Typed admission and resume

Run `sh lab/parking/run-reload.sh typed` from the repository root.
The SDK container builds four earlier routers and fourteen components that
also export [deferred policy](../../wit/deferred/policy.wit). Each typed
component grants both ordinary INVITE routing checks. Their additional
admission and resume decisions differ.

The runner invokes the following checks with networking disabled.

1. `failure_conformance --deferred DIR` checks the components directly
   in Wasmtime. An explicit denial, invalid continuation and an actual
   unreachable-instruction trap must be distinguishable.
2. The registration race test uses the registration-only guest. A
   committed ordinary registration must connect a call. The same guest
   must refuse a push wake in the uninstrumented process. The runner
   sets `KSIP_RACE_WAKE_COMPONENT` to the typed allow guest for a second
   server. This holds resume results after the initial push and forces
   cancellation, expiration and a replacement connection before delivery.
   All three calls must replay the original final response and emit one
   wake and one cancellation each.
3. `typed_wire.py` runs six fresh access servers. It checks a rejected
   downgrade, a signed candidate with an incompatible resume signature, pinned grants and denials during reload, a trap and
   recovery, invalid or refused admissions, trigger selection and
   upgrading with two earlier-ABI waits. It waits for retirement of the
   older generations after the calls drain.
4. `failure_conformance --late-fork DIR` distinguishes a trapping
   authorization from explicit denial, absent capability and success.
   A subsequent resume must still work. The dedicated
   [second-device gate](late_fork_wire.py) uses a fresh server per case.
   It registers a distinct handset through a real upstream Digest exchange,
   then verifies the request target, Via, duplicate refresh, two-branch
   limit, each winner and both successful dialogs through ACK and BYE.
   A signed downgrade must fail. A compatible upgrade must preserve the
   existing call's decision. Negative cases cover cancellation, final
   response, absent extension, denial and trap.
5. `KSIP_RACE_FORK_COMPONENT` enables five further cases in the
   instrumented test. It overlaps registration with initial wake approval,
   then holds an approved second branch across the first answer,
   cancellation, decision expiry and a disconnect. The test-only
   `late-approved` file is created only after an actual grant. No such
   barrier is compiled into the release server.
6. The [offline device gate](offline_devices_wire.py) authenticates two
   handsets before either disconnects. If one remains live, it requires
   delivery on that flow through ACK and BYE with no push. A second
   live phone omitting INVITE from its methods must remain silent.
   When no active phone accepts INVITE, the PBX receives 480. A refresh
   admitting INVITE must preserve that final on retransmission while a
   fresh call succeeds. When both disconnect, the suite checks reverse
   disconnect order,
   a stale wake, a tokenless refresh that reverses priority, an older
   device's decline followed by the selected device's wake, and a valid
   decline. Each offline case requires one gateway invite and cancellation, exact
   WS delivery where applicable, and final SIP 486 or 487 with ACK.
   A wake lacking INVITE support must leave the call waiting for a
   corrected refresh. A correlated decline must still return 486.
   The synthetic gateway records requests. It cannot attest to push
   delivery or the phone chosen by a live gateway.
7. The [repeated reload gate](deferred_churn_wire.py) keeps one process
   alive for 12 calls. Two batches each exceed the four simultaneous
   waits allowed for the address by cancelling and acknowledging one call
   at a time. A separate wait expires at the native 30-second deadline.
   A final call must connect and clear through BYE. The gate checks one
   wake and one cancellation per call, replayed responses and retirement
   of all three replaced generations. The test uses real transaction
   timers and can take more than two minutes. It observes quota reuse and
   logged generation retirement. The separate ignored Forge test
   `access_server::deferred_churn_drain` repeats the same workload with
   a fourth reload after the successful call. It requires nonempty
   waiting and retained states followed by nine zero resource counts in
   the test executable. This profile has no media relay.
8. The [live fork gate](live_fork_wire.py) starts with two or three live
   phones. It requires two distinct branches, no parking response or push,
   either winner, crossed successes with two ACKs and two BYEs, upstream
   cancellation, exact denial and trap replay, and signed downgrade refusal.
   Three-phone cases check a URI tie-break, distinct Contact q values
   and a quoted methods list that excludes INVITE. Neither upstream
   Digest attempt may disclose the routing preferences.
   Wasmtime conformance distinguishes the denial and trap outcomes.
9. `KSIP_RACE_LIVE_COMPONENT` holds the live policy grant before commit.
   Cancellation, expiry, a tokenless refresh, a disconnect and registration
   of a third phone must all prevent delivery to either selected flow.

10. The [gateway outcome gate](push_outcome_wire.py) exercises an accepted
    wake with no targets, a lost HTTP reply and two delayed replies after
    CANCEL or a completed branch. It checks SIP final replay and the exact
    wake and cancellation IDs in the journal. A fifth scenario gives only
    the disposable child a Linux file-size limit. Its first binding fits,
    the next journal write fails, and both that call and a subsequent one
    must receive 503 without any wake or cancellation reaching the gateway.
    The sixth kills the isolated KSIP process after a lost gateway reply,
    restarts with the same journal and registers the device again. Repeating
    the old INVITE must return a repeatable 503 with no second push. A new
    Call-ID must reach the gateway. Two additional cases leave one or two
    free journal entries after registration. The first rejects the INVITE
    with 503 and no gateway traffic. The second consumes exactly the last
    two entries for the wake and matching cancel. Both verify the offline
    audit tool refuses to read a journal held by the real KSIP process.
    A ninth case starts with three entries free. The gateway drops the
    first wake's reply. A competing wake gets 503 without dispatch, then
    the first caller cancels and receives 200 and 487. Exactly the first
    wake and its cancellation are recorded.
    The runner also executes [ten offline checks](test_journal_audit.py).
    See the [operator procedure](../../docs/push-journal.md).

11. The [extended journal gate](journal_capacity_wire.py) runs seven cases
    with an 8,192-ID limit, including pressure warnings, competing calls,
    process loss, duplicate suppression past the original limit and refusal
    to reopen an oversized history at the old limit. To include recovery of
    1,048,574 records, run the following inside the isolated Linux Docker
    test container with the release binary and the access policy mounted.

    ```sh
    KSIP_TEST_LARGE_JOURNAL=1 python3 -Bu lab/parking/journal_capacity_wire.py \
      "$KSIP_BINARY" "$ACCESS_COMPONENT"
    ```

    The last case registers one more device, measures the server's Linux
    peak resident memory, stops it, audits the file and verifies that a
    failed downgrade leaves its contents intact.

The test components exercise policy boundaries using synthetic identities.
For the separate access policy used with a private PBX, see the
[WS policy build](../ws-upstream-policy/README.md) and
[deployment requirements](../../docs/adr/upstream-access.md#typed-registration-continuations).

## Registration during offline authorization

Run `sh lab/parking/run-reload.sh race` from the repository root. The
runner sets `KSIP_RACE_COMPONENT` to the absolute path of the allow
component in the guest volume. It runs the ignored Forge test
`access_server::registration_admission_race` with Docker networking disabled.
When running all ignored tests together, supply the same variable and
include both `scripts` and `lab/parking` in the workspace.

The test starts a second copy of the Rust test executable. A temporary
file pauses consumption of parking policy results after lookup while
registration, CANCEL and transaction timers continue. The fixture
normally releases the result after the WS client sees registration succeed
and within the original two-second deadline. It checks cancellation, a
marker for an unrelated call, and an ordinary registration that connects
one branch through ACK and BYE without a push or cancellation event.
An independent WS call must finish while the first decision remains
queued. A separate deadline case holds the result past two seconds,
checks 503 and requires an identical retransmission after release.
The file check and server adapter exist only in test builds. Run the
other wire gates separately against the intended release executable.

## Pinned resume authorization

The runner first executes `failure_conformance --parking` in Wasmtime. Each of the three resume components must grant offline admission, return the expected inbound outcome (relay, drop or guest trap) and accept a subsequent offline request. The network test alone cannot distinguish a trap from an explicit denial because both produce 503.

`sh lab/parking/run-resume.sh` builds the real server and the eighteen test policy components in the same isolated Docker images and volumes as the reload gate. It checks a parked allow generation while the active generation denies inbound routing, then waits pinned to denying and trapping generations after activation of an allowing generation. The latter cases require a native 503, no WebSocket INVITE, one push and one cancellation even after a duplicate INVITE, followed by a complete successful call. Temporary signing keys and synthetic credentials are removed on exit.

The legacy artifacts are `/cache/guest/parking-generations/{allow,deny,deny-inbound,trap-inbound}.wasm` in the configured guest volume and `/cache/forge-target/debug/ksip` in the configured target volume. This is synthetic process-level signaling coverage, not browser, media, Asterisk or production acceptance.
