# Native workspace and source provenance

The native workspace targets Linux first. Combine protocol types and datagram
parsing in ksip-sip, keep Wasmtime in ksip-runtime, and compose the server in
ksip. The two libraries must remain independent. A local health responder
can therefore run before a routing component has been accepted. Guest builds
use independent targets and locks. The shared contract lives in wit/router.wit.

The native build uses the Rust 2024 edition, resolver 3 and a checked-in lock.
Disable dev debug information to reduce container storage pressure while
compiling the runtime and strip release symbols. Keep unwinding semantics
unchanged. Validate both the dev target and the actual musl runtime.

## Licensing decision

Implement from the supplied specification and protocol behavior. Do not import
Kamailio code, require private service checkouts, or ship the hypothetical
migration examples. The repository owner has not selected a distribution
license. Keep first-party packages unpublished and leave their license fields
unset pending that decision. A dependency license inventory does not grant a
license for this project or clear it for redistribution.

Review the resolved dependency metadata with
`forge metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-musl`
in the dev container. The initial native inventory had 99 third-party packages
with declared licenses and three first-party packages with no declaration.
Re-run the inventory for releases, including the separate SDK toolchains and
image layers, and collect required notices before distribution.
