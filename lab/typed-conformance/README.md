# Typed 0.2 event conformance

This offline lab compiles real components for the existing 0.2 WIT. The valid
fixture checks the incoming-request method and revision, including an extension
method, and requests URI/header edits. Two test-only WIT variants generate an
incompatible 0.3 import and a 0.2 component that actually imports an ungranted
capability; neither variant alters the production WIT.

The host checks the new explicit default-deny grants, denial of individual URI
and header capabilities, protected-header rejection, relay authorization,
invalid event revision, input size limits, trap and loop interruption, and
independent concurrent invocations. It also checks that the older compatibility
API retains its original behavior. The compatibility API grants edits and relay
and must not be used as a substitute for deployment-scoped grants.

From the repository root on a Linux Docker host, after preparing the pinned
`ksip-dev:0.2.2` and `ksip-rust-sdk:0.1.0` images and populating
`ksip-registry` with the locked dependencies:

```sh
sh lab/typed-conformance/run.sh
```

Separate KSIP target volumes and ignored `artifacts/typed-conformance` keep
outputs isolated. The ABI currently supports only incoming-request events and
relay results in the native 0.2 API. It has no initialization/config event,
tenant-aware grants, deadline/cancellation context, response handling, or
transaction/branch resources. These tests do not establish cross-invocation
stale-handle rejection, production generation deployment, SIP listener routing,
fallback, tenant isolation, or network acceptance.
