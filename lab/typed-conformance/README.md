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
stale-handle rejection, full stateful interop, fallback, tenant isolation, or production readiness.

## Standalone opt-in profile

The default routing profile remains the legacy 0.1 ABI. For the restricted
trusted UDP proxy only, use a compiled 0.2 component and opt in explicitly:

```toml
[routing]
component = "router.wasm"
profile = "scoped-v02"
allow_edits = true

[routing.scoped_grants]
read_request_uri = true
rewrite_request_uri = true
append_header = true
relay = true
```

Omitted grant fields are false. With no grants, typed relay is denied. URI or
header edit grants require `allow_edits = true`; that switch does not itself
grant guest capabilities. Native proxy validation still restricts target and
header edits, and the transaction owner performs revision-checked commit.

Scoped-v02 currently requires a configured single trusted UDP proxy and
rejects access, registrar, WS, TCP/TLS, outbound, reload, named services,
media, dispatcher, proxy groups and `--dns-pin` combinations before binding.
The signed reload format remains 0.1-only. The 0.2 WIT has no initialization
export; startup compiles and instantiates the component before binding, but
does not run a policy event as a readiness probe. Active manager generations
pin their immutable ABI and grants, and activation rejects changes to either.
This is a restricted relay profile, not 0.2 SIP or SDK parity.
