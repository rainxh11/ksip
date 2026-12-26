# Go routing feasibility fixture

Build and run all Go checks in Linux Docker from the repository root:

```sh
docker build -f sdks/go/Dockerfile -t ksip-go-sdk:0.1 .
docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1
```

This generates bindings from the repository WIT, runs native policy tests,
builds and validates `artifacts/go.wasm`, `artifacts/go-production.wasm`
and `artifacts/go-proxy.wasm`, then prints their component interfaces.
The first selects the `ksip_test` tag
and exposes synthetic `TRAP`, `LOOP`, `INVALID`, `INJECT`, `DENY`, `ECHO`,
`STAGE` and `PROTECTED` methods for host conformance. The production build
excludes the fixture code; those methods receive the normal 405 reply.
`ECHO` accepts an exact `yes` header value, and `STAGE` writes and reads
`X-Ksip-Stage: yes` in the invocation's private staged view. `PROTECTED`
expects the host to reject changes to Via. These fixtures do not prove that a
host enforces quotas or protects headers; the actual host tests must do so.
This is an isolated feasibility fixture, not a supported production SDK.

The separate `ksip_proxy` build tag selects the same lab policy as the Rust
`proxy-lab` guest. OPTIONS returns 200. INVITEs for users 100, 101 and 102
at the exact lab domain select Asterisk A. User 110 selects serial failover,
111 selects parallel branches and 112 selects the authorized redirect.
The guest returns 403 for all other requests. The host validates each
proposal. Build this profile without `ksip_test`.

To check the component in Wasmtime, run the following from the repository
root. The [wire tests](../../lab/faults/README.md) also accept
`go-proxy.wasm` wherever the Rust guest is used.

```sh
docker run --rm -v "$PWD:/workspace" -w /workspace ksip-dev:0.2.2 \
  forge run --locked -p ksip-runtime --bin proxy_conformance -- artifacts/go-proxy.wasm
```

The compiler uses `wasm-unknown` with no WASI; the guest allocator forwards
the canonical ABI realloc operation to the pinned TinyGo internal allocator.
The target uses a leaking allocator, requiring bounded, disposable instances;
it is not an implementation of reusable guest pooling. The native mock test
does not replace actual Wasmtime component and resource-lifetime tests.
