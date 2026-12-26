# Host staged-relay and deployment conformance

This synthetic offline lab compiles a real test-only component for the existing
`ksip:routing@0.1.0` world, then stages and activates it through the production
`Generation` and `Manager` APIs. The native host authorizes a staged relay to
`sip:100@target.invalid`: the guest rewrites the original URI, appends
`X-Policy-Trace` and removes `X-Remove`. It exercises both the legacy proposal
API and the one-pass proxy API, preserving explicit denial and drop decisions.
Invalid edits (including those before denial or drop), an invalid target, an
invalid reply, authorization denial and a guest trap must not expose edits.
It then proves a fresh invocation works, rejects malformed and incompatible
candidate deployments, checks initialization rejection and trap, and verifies
an old lease remains pinned until released. All content is synthetic.

From the repository root on a Linux Docker host, after building the pinned
`ksip-dev:0.2.2` and `ksip-rust-sdk:0.1.0` images and populating the
`ksip-registry` volume with the locked dependencies, run:

```sh
sh lab/host-conformance/run.sh
```

The script uses separate KSIP target volumes and creates ignored output under
`artifacts/host-conformance`. The packages and component tooling are locked;
the run is offline. It does not exercise network sends, the live proxy commit
path, transaction revision races, fallback after external effects, SIPp or
production readiness. A caller of the one-pass API must still authorize both
rewritten URI and target, enforce revision and generation, and commit native
state before any send.
