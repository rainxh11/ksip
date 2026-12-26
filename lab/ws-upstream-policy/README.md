# WS upstream REGISTER and INVITE policy fixture

This test-only 0.1 router accepts sanitized `REGISTER sip:local.sip` and
`INVITE sip:<user>@local.sip` metadata. For browser-originated requests it proposes
one fixed UDP PBX socket; for the `pbx-inbound` or `pbx-offline` listener it
proposes only the local Request-URI. The owner selects and revalidates the actual WS flow. It is not an SDK and does not send traffic.
The builder validates that `KSIP_WS_POLICY_TARGET` is a private or loopback IP
socket with a nonzero port; the default is `127.0.0.1:5090`. Set it explicitly
to the isolated lab's PBX address. The policy worker must be configured with the
same domain and socket, and requires an explicit grant.

Set `KSIP_WS_DEFERRED=1` in the SDK container to include the
[typed mobile policy](../../wit/deferred/policy.wit). The default build
retains the earlier router ABI. The typed build also needs
`wit/deferred/policy.wit`. The build script stages a combined world in a
temporary directory. The guest retains versioned admission state and checks
the qualified mobile URI, generation, revisions, schema and remaining
time before authorizing one registered binding. The native host selects
and revalidates that binding. Test the compiled file in the KSIP development
container with `forge run --offline --locked -p ksip-runtime --bin failure_conformance -- --access-deferred PATH`.

Set `KSIP_WS_LATE_FORK=1` together with `KSIP_WS_DEFERRED=1` to export
the optional late-fork authorization. It accepts registration triggers only,
and applies the same saved identity, generation, revision, schema and deadline
checks as resume. The native owner still selects and revalidates the binding.

From the repository root, in a Linux shell:

```sh
docker run --rm -v "$PWD:/work" -v ksip-registry:/cache/cargo -v ksip-scoped-guest-target:/cache/target -w /work -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target -e CARGO_BUILD_JOBS=2 -e KSIP_WS_POLICY_TARGET=172.29.44.10:5060 ksip-rust-sdk:0.1.0 sh lab/ws-upstream-policy/build.sh
docker run --rm -v "$PWD:/work" -v ksip-registry:/cache/cargo -v ksip-admit-target:/cache/forge-target -w /work -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/forge-target -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=2 -e KSIP_WS_POLICY_COMPONENT=/work/artifacts/ws-upstream-policy.wasm -e KSIP_WS_POLICY_EXPECT_TARGET=172.29.44.10:5060 ksip-dev:0.2.2 forge test --offline --locked -p ksip --lib access::policy::tests::real_component_policy_is_scoped_and_bounded -- --ignored --exact
```

Use the same address for both variables. The fixture contains no credentials;
the test supplies synthetic private headers and a body, and confirms they are not exposed.
INVITEs must already be authenticated by the native caller; the guest never sees SDP.
This unit-level conformance test does not establish a live registration, a SIP
send, durable recovery, or end-to-end WebSocket acceptance. The native
coordinator must recheck revision, liveness and deadline before applying the
result and must deny immediately on worker submission failure.

To keep a running lab's existing artifact untouched, set
`KSIP_WS_POLICY_OUTPUT=artifacts/ws-upstream-policy-reverse.wasm` when invoking
`build.sh` and use that path for `KSIP_WS_POLICY_COMPONENT`. The fixture uses
revision `u64::MAX` to propose an intentionally incorrect inbound target in
the negative test. No generated WASM is checked in.

For `pbx-offline`, the native park owner must first match the fixed PBX peer
and trusted PBX authorization, and prove an unambiguous configured mobile alias
and tenant have no live registered WS flow. The guest cannot establish this
proof; the owner must recheck it when applying the result.

To authorize direct delivery to two already registered mobile devices
in the access lab, build with `KSIP_WS_DEFERRED=1`,
`KSIP_WS_LATE_FORK=1` and `KSIP_WS_LIVE_FORK=1` in the Rust SDK
container. The third flag requires both other flags. The guest verifies
the initialized generation, revisions and qualified mobile namespace.
The host owns device selection and enforces the tenant and live-flow
checks described in the [access ADR](../../docs/adr/upstream-access.md#two-phones-already-registered).
