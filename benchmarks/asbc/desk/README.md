# Synthetic UDP desk-phone events

This fixture applies the existing Rust `desk-phone-lab` policy and equivalent
Go and C# components to the same isolated [desk-phone wire probe](../../../lab/desk-phones/README.md).
It tests functional behavior, not throughput. Synthetic Alice and Bob may be
watched; Carol and all unlisted routes are denied. The native server owns
registration, authentication, event validation, dialogs and forwarding; the
policy's proposed targets alone do not grant access.

From PowerShell 7 with the pinned KSIP images, offline Rust registry and
NuGet store available:

```powershell
docker build --target runtime --build-arg KSIP_FEATURES=browser-edge -t ksip:bench-desk-native .
foreach ($target in 'rust','go','csharp') {
    ./benchmarks/asbc/desk/run.ps1 -Target $target
}
```

The default server image is `ksip:bench-desk-native`; override with
`-ServerImage` for another compatible local `ksip:` image. Each invocation
builds one component in an isolated container with one CPU, runs the probe
as a non-root user on loopback with `--network none`, prints the server
image ID and input hashes, then removes its ignored temporary files. Rust
uses Forge with the read-only offline registry and a `/tmp` target. Go uses
the pinned SDK image. C# uses locked packages from the read-only store and
builds the existing pinned wasi-virt adapter in scratch; that adapter build
requires network access for its pinned build dependencies, while the wire
probe has no network. C# uses the host's restricted `csharp-desk` profile
and clock virtualization. Never run this with production data or endpoints.

The probe covers dialog and presence subscriptions, matching NOTIFY and
responses, refresh, unsubscribe, retransmission, unregister revocation,
notifier failover, timeout, stale traffic, and forged or unsupported inputs. It checks signaling, not
physical phones, media, production capacity or deployment equivalence. The
Rust and Go guests have no WASI imports. C# requires host support for its
restricted profile; without it, the C# run must fail rather than grant broad
WASI access. This is a synthetic KSIP language comparison, not a claim of
Kamailio parity.

## Evidence

Failover checks on 2026-12-27 used `ksip:bench-desk-native` image
`sha256:c35abcf7be0cfce0d96658d34e804730b98ea30c0d2b2d32548fa5c860f85b6f`
(binary SHA-256 `e810b2ee49a7e49d5628074ba8943d4fe65c8208a5587db3ae862206df227ef5`).
`./benchmarks/asbc/desk/run.ps1 -Target rust`, `-Target go` and
`-Target csharp` each exited 0. C# restore could not reach vulnerability feeds
(NU1900); the adapter build emitted an upstream unused-variable warning.
The synthetic wire cases cover both event packages, eligible final failures,
403, stale primary traffic, pinned refresh, early NOTIFY, registration
revocation, provisional responses, silence failover and the original timeout.

The translated-port rerun on the same image passed 40 wire checks for each
SDK (120 total, all exit 0). It repeated dialog and presence delivery,
provider failover and revocation with a separate socket at the advertised
Contact. Only the authenticated source socket received notifications.
The [reference fixture](../desk-reference/README.md) exercises the same
port distinction with a fixed synthetic account.

On 2026-12-27, against `ksip:bench-desk-native` image
`sha256:d718df779149fdb98d23acd8f916ae72a594327dffc82f7b8f60199c14b75d1d`
(binary SHA-256 `96f93f9a7abc95c9ec51277017175e5d1fb5d36a197c828a05db68d41e79c184`):

| Target | Command | Result | Component SHA-256 |
| --- | --- | --- | --- |
| Rust | `./benchmarks/asbc/desk/run.ps1 -Target rust` | Exit 0; 5 location tests, 5 desk tests, component validation and 19 wire markers passed | `37ead5a7f8562213e6cb062141a5ae46879bfcf67c6c9bb4899a87dbb28147e2` |
| Go | `./benchmarks/asbc/desk/run.ps1 -Target go` | Exit 0; policy test, component validation and import check, 19 wire markers passed | `04ba3fa82372c95ef09ddb4067479803ebb43dd757f950c11b153815c376c77b` |
| C# | `./benchmarks/asbc/desk/run.ps1 -Target csharp` | Exit 0; guest and adapter built, component validated and 19 wire markers passed with `csharp-desk` | `e2ebf0d6488170180d72518ae53a07f6411a32496b4f131989323dfcff5cc99f` |

The first Go attempt failed to link Wasm host imports in native tests. Moving
the Wasm exports behind their target build constraint fixed the issue before
the successful run. C# offline restore reported NU1900 warnings because it
could not reach vulnerability feeds; that is not a vulnerability audit. The
pinned wasi-virt build also emitted an upstream unused-variable warning.
