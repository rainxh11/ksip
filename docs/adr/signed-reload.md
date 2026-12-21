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
strict TOML with exactly these fields:

```toml
expected = 1
generation = 2
component = "candidate.wasm"
sha256 = "<64 lowercase hexadecimal characters>"
config_digest = "<64 lowercase hexadecimal characters>"
state_schema = 1
world = "ksip:routing/router@0.1.0"
```

The component digest covers the exact bytes returned to the host. The config
digest is the SHA-256 of the existing compact guest configuration JSON; it
must match the active snapshot. `expected` must equal the active generation,
and `generation` must be exactly its successor. Bad signatures, incompatible
schema/world/configuration, stale generation, malformed or changed files fail
closed with sanitized errors. This validation cannot add guest capabilities.

`fallback_on_trap` defaults to false; true is rejected until a separately
reviewed fallback implementation exists. The signer retains its private key
outside the server. Signed input establishes authorization and integrity, not
component safety: the host must still validate imports, compile and initialize
under quotas, compare-and-swap activation, pin in-flight work and retain the
previous generation. This change alone implements none of those operations,
call survival, fallback, persistence or production readiness.
