# Signed local routing candidate

Status: initial phase 5 slice; host activation and live-call evidence are separate.

An operator may opt in to `[reload]` only for the fixed single-proxy profile.
Registrar, C# clock, guest edits and proxy groups are incompatible. Native TCP
and TLS health listeners may remain enabled. In this profile the stateless
guest `/route@domain` path is disabled; only the configured proxy path uses the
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
strict TOML with these required fields and one optional fallback field:

```toml
expected = 1
generation = 2
component = "candidate.wasm"
sha256 = "<64 lowercase hexadecimal characters>"
config_digest = "<64 lowercase hexadecimal characters>"
state_schema = 1
world = "ksip:routing/router@0.1.0"
# Optional: fallback_sha256 = "<64 lowercase hexadecimal characters>"
```

The component digest covers the exact bytes returned to the host. The config
digest is the SHA-256 of the existing compact guest configuration JSON; it
must match the active snapshot. `expected` must equal the active generation,
and `generation` must be exactly its successor. Bad signatures, incompatible
schema/world/configuration, stale generation, malformed or changed files fail
closed with sanitized errors. This validation cannot add guest capabilities.

`fallback_on_trap` defaults to false. A candidate authorizes fallback only if
the operator sets it to true and the signed manifest explicitly includes
`fallback_sha256`, matching the initial bootstrap component loaded at startup.
The candidate and bootstrap hashes must differ. A missing field disables
fallback; an invalid field or a field without operator opt-in rejects the
candidate. The bootstrap hash is computed from already-loaded component bytes,
not a later filesystem read. This is authorization only: the host must enforce
eligible precommit trap classification, equivalent policy and no replay after
a committed effect. Ordinary denials and post-effect failures must not trigger
fallback. The signer retains its private key
outside the server. Signed input establishes authorization and integrity, not
component safety: the host must still validate imports, compile and initialize
under quotas, compare-and-swap activation, pin in-flight work and retain the
previous generation. This change alone implements none of those operations,
call survival, fallback, persistence or production readiness.

