# Signed local routing candidate

The single-proxy profile supports routing-only replacement via SIGHUP. The
operator controls the bootstrap, trust key and static host configuration.

An operator may opt in to `[reload]` only for the fixed single-proxy profile.
Registrar, C# clock and proxy groups are incompatible. Guest edits remain
incompatible with legacy 0.1 reload; explicitly granted scoped-v02 edits are
allowed under the native staged-relay constraints. Native TCP and TLS health
listeners remain available only for the legacy profile. In this profile the stateless
guest `sip:route@domain` path is disabled. Only the configured proxy path uses the
routing generation. The initial `router.wasm` remains the trusted bootstrap
component loaded by the operator at startup.

`public_key` is a sibling `.pub` file containing exactly 32 raw Ed25519 public
key bytes. The key is read once and pinned at configuration load. `manifest`
is a sibling `.toml` name; its signature is the same name plus `.sig` and must
contain exactly 64 raw bytes. The manifest and component are read only when a
candidate is requested. All reload files must be bounded regular files opened
without following a final symlink; FIFOs, traversal and nested paths are
rejected. The manifest limit is 16 KiB and the component limit is 8 MiB.

The detached signature authenticates the exact manifest bytes. The manifest is
strict TOML with these required fields and two conditional optional fields:

```toml
expected = 1
generation = 2
component = "candidate.wasm"
sha256 = "<64 lowercase hexadecimal characters>"
config_digest = "<64 lowercase hexadecimal characters>"
state_schema = 1
world = "ksip:routing/router@0.1.0"
# Optional: fallback_sha256 = "<64 lowercase hexadecimal characters>"
# Required only with [services]: service_profile = "route-lookups-v1"
```

The component digest covers the exact bytes returned to the host. The config
digest is the SHA-256 of the existing compact guest configuration JSON; it
must match the active snapshot. `expected` must equal the active generation,
and `generation` must be exactly its successor. Bad signatures, incompatible
schema/world/configuration, stale generation, malformed or changed files fail
closed with sanitized errors. This validation cannot add guest capabilities.

With fixed startup `[services]` grants, fallback must be disabled and every
signed manifest must contain `service_profile = "route-lookups-v1"`. The field
is forbidden when services are absent. A signed candidate cannot modify the
startup endpoints, service names or permissions; those remain host-owned.

For explicitly configured `profile = "scoped-v02"`, the signed world is
`ksip:scoped/scoped-router@0.2.0` and every manifest must include a
`[scoped_grants]` table with all four boolean fields `read_request_uri`,
`rewrite_request_uri`, `append_header`, and `relay`. Every field, including a
false value, is required and must equal the immutable operator startup grants.
Legacy manifests must not include this table. Scoped reload rejects named
services, fallback opt-in or fallback authorization, legacy components, and
unsupported profiles; it does not switch ABIs or grants. Scoped candidates are
compiled and instantiated before activation, but 0.2 has no initialization
export. See [the typed lab](../../lab/typed-conformance/README.md) for an
example and the limited loopback process test.

`fallback_on_trap` defaults to false. A candidate authorizes fallback only if
the operator sets it to true and the signed manifest explicitly includes
`fallback_sha256`, matching the initial bootstrap component loaded at startup.
The candidate and bootstrap hashes must differ. A missing field disables
fallback; an invalid field or a field without operator opt-in rejects the
candidate. The bootstrap hash is computed from already-loaded component bytes,
not a later filesystem read. The signer keeps the private key outside KSIP.

## Activation and retirement

One background worker verifies and compiles the candidate. It initializes a
fresh legacy guest, or instantiates a scoped guest without an initialization
export, before offering the result to the ingress loop. Only that loop can
activate a candidate, after checking the expected generation and unchanged
configuration. It never replaces a listener or modifies a live guest.
Transactions and dialogs keep their original generation, including forks and
retransmissions. Each queued job holds a strong reference. The manager can
retain four generations including the active one. If a fifth cannot fit,
activation fails. The host retires an old version only after its transactions,
dialogs and worker references have drained. Rollback signs a new consecutive
generation using the previous component bytes.

## Recovery policy

Fallback is restricted to an explicitly approved pair of components under the
same host policy. A signer who approves this pair must verify that the
bootstrap enforces equivalent authorization for the affected requests. The
server cannot infer semantic equivalence from two Wasm binaries. Keep fallback
disabled when a change revokes permissions or tightens access.

Only an unreachable instruction during the primary request handler qualifies.
Initialization failures, timeouts, resource exhaustion, typed errors, invalid
decisions and application responses including 403 and 503 are ineligible.
An admitted initial INVITE must still be pending with matching revision,
generation, source and remaining deadline. The native 100 Trying response
does not create a downstream branch. Any downstream send attempt, ambiguous
delivery, CANCEL or prior recovery closes the gate. Reserving the sole
recovery advances the revision before requeueing. A late primary result
cannot subsequently commit. Both decisions pass the same native destination
checks. The opt-in profile retains the bootstrap while it can serve recovery.

## Emergency revocation of named lookups

On a running server with `[services]` enabled, an operator can send SIGUSR1
to revoke all three named lookups for the rest of the process lifetime.
Check for `Named services revoked` in the server log. Only use this signal
on that profile once the listener has started. Other profiles do not
install the handler.

The flag applies to new and draining generations. Queued work checks the
flag before network I/O. Pending calls receive 403 and late results cannot
authorize a branch. The host checks resumed guest results again before
committing. A request already sent to the adapter cannot be recalled.
This control affects lookup permissions only. Established dialogs and
unrelated routing continue. SIGHUP cannot restore access. Check the
operator configuration before restarting, since the flag is process-local.

## Limits

This local lab uses three sibling files instead of a package archive.
Activation and generation numbers are in memory. A restart loads the
operator-provided bootstrap again, so the arrangement does not supply
persistent rollback protection by itself. Scoped-v02 can opt into an externally
maintained trusted monotonic checkpoint and cooperative lock, as documented in
the [typed lab](../../lab/typed-conformance/README.md); a mutable file alone is
not an independently trustworthy monotonic source. It also lacks live key
revocation, canary assignment and a hard wall-clock limit for compilation. Shutdown can wait for
the single staging worker. See [acceptance evidence](../../STATUS.md) for
the checks that have run.
