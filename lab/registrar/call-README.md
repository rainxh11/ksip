# Registered calling lab

This isolated, synthetic lab is separate from the registration-only suite. It
creates fresh credentials in a disposable Compose volume, loads
`artifacts/location.wasm`, and registers Alice and Bob through real UDP Digest
challenges. Bob then runs a real SIPp UAS while Alice drives a call through
KSIP. The scenario checks INVITE, Record-Route, 200, ACK, BYE and final 200.
Alice's short-lived binding expires after the 2xx ACK and before BYE, so the
established dialog must remain usable.

Before and after the call, the runner tests unknown/foreign targets, spoofed
From, an unregistered source tuple, an expired caller and an expired callee.
Bob's SIPp scenario must reject unexpected early traffic; after the call its
supervisor counts and rejects any further downstream INVITE. A rejection can be
a 403/404/480/481 or a silent drop, and never counts as a successful call.
The runner stores only fixed readiness/status markers, no raw SIP or credentials.

Build the integrated `ksip:lab` image, ensure `artifacts/location.wasm` exists,
and run from the repository root in Linux:

```sh
sh lab/registrar/call-run.sh
```

A passing run demonstrates the specific isolated UDP signaling scenarios above.
It does not establish audio, TLS, WebSocket, general SIP interoperability, or
production readiness.
The current live fixture has no controlled pause between guest dispatch and
commit; binding expiry or unregister during that interval requires deterministic
host tests or a future barrier-enabled guest. The post-commit expiry scenario
does not establish the pending-invocation race.

For the separate fail-closed guest-trap check, build `artifacts/failure.wasm`
with `sdks/rust/build.sh`, then run `sh lab/registrar/call-failure-run.sh`.
The actual INVITE guest trap is independently verified by
`forge run --locked -p ksip-runtime --bin failure_conformance -- artifacts/failure.wasm artifacts/rust.wasm`.
This test checks native health before and after, distinguishes an admitted
request (100 then 500) from a spoofed source rejected before dispatch (403),
and observes zero downstream INVITEs. It does not exercise fallback or replay.
