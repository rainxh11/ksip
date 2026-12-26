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
rejects access, registrar, WS, TCP/TLS, outbound, named services, media,
dispatcher, proxy groups and `--dns-pin` combinations before binding. Signed
reload is supported only with the same typed profile and grants, and with
fallback disabled. The 0.2 WIT has no initialization
export; startup compiles and instantiates the component before binding, but
does not run a policy event as a readiness probe. Active manager generations
pin their immutable ABI and grants, and activation rejects changes to either.
This is a restricted relay profile, not 0.2 SIP or SDK parity.

## Signed scoped reload

Use the existing pinned Ed25519 public-key and detached-signature reload setup
with `fallback_on_trap = false`. The signed manifest must name the 0.2 world
and explicitly list **all four** operator grants, including any false values:

```toml
expected = 1
generation = 2
component = "candidate.wasm"
sha256 = "<64 lowercase hex characters>"
config_digest = "<current application config digest>"
state_schema = 1
world = "ksip:scoped/scoped-router@0.2.0"

[scoped_grants]
read_request_uri = true
rewrite_request_uri = true
append_header = true
relay = true
```

The manifest's grants must exactly match startup policy, not expand, reduce,
or default it. Missing or unknown flags, typed fallback authorization, other
worlds, incompatible components, signature or digest failures, and nonconsecutive
sequences are rejected without changing the active generation. An operator may
sign known-good previous component bytes as a new consecutive generation to
roll back behavior; existing in-flight leases retain their original component
and grants. Normal 0.1 signed manifests
retain their existing format. Changing ABI, grants or configuration requires a
restart and a separately authorized startup configuration.

Sequence checks apply within the running process: `expected` must equal the
active ID and `generation` must be exactly one greater. Without the optional external fence below, the loader does not persist an
anti-rollback counter across restart and returns to the configured bootstrap
generation. The lab is not a production key-management procedure. The lab creates and
destroys a synthetic signing key in a temporary directory and exercises real
HUP activation on loopback with Docker networking disabled.

## Optional externally managed restart fence

For a trusted external monotonic publisher, add `fence = "fence.toml"` to the
scoped-v02 `[reload]` table. The file and the stable sibling
`fence.toml.lock` must be regular, single-link files owned by root or the
service user and not group/other writable; their parent directory must also
be owned by root or the service user and not group/other writable. The
checkpoint is strict TOML with no other fields:

```toml
generation = 2
sha256 = "<64 lowercase hex characters of the authorized component>"
```

A separate trusted publisher must retain an actually monotonic value across
process and host restarts; an ordinary file and its permissions cannot by
themselves prevent a privileged or compromised writer from rolling it back.
All publishers must take an exclusive `flock` on the stable lockfile, publish
the signed manifest, detached signature and exact component, then atomically
replace and durably sync the checkpoint and directory before releasing the
lock and issuing HUP. Never replace the lockfile itself. The server acquires a
nonblocking shared lock during verification and holds it through activation;
a busy or invalid fence rejects the candidate without changing active state.

At startup, checkpoint 1 must match the configured bootstrap digest. A later
checkpoint must match the current signed manifest's exact generation and
component digest; the server verifies and instantiates it before binding, or
exits without listening. A crash after the trusted publisher advances the
checkpoint but before HUP therefore reconciles to the already authorized
candidate on restart, or fails closed if publication was incomplete. Numeric
replay is rejected against the externally retained generation. This protection
depends entirely on the provider's monotonicity, durable writes and cooperative
locking; a restored or equivocated external checkpoint is outside the guarantee.
The optional fence is currently scoped-v02 only and never enables fallback.
The loopback test covers process restart and abrupt process termination, not
power-loss durability or an independent monotonic hardware service.
