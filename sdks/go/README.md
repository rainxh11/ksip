# Go routing feasibility fixture

Build and run all Go checks in Linux Docker from the repository root:

```sh
docker build -f sdks/go/Dockerfile -t ksip-go-sdk:0.1 .
docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1
```

This generates bindings from the repository WIT, runs native policy tests,
builds `artifacts/go.wasm`, `artifacts/go-production.wasm`, and
`artifacts/go-proxy.wasm`, validates each
and prints their component interfaces. The first selects the `ksip_test` tag
and exposes synthetic `TRAP`, `LOOP`, `INVALID`, `INJECT`, `DENY`, `ECHO`,
`STAGE` and `PROTECTED` methods for host conformance. The production build
excludes the fixture code; those methods receive the normal 405 reply.
`ECHO` accepts an exact `yes` header value, and `STAGE` writes and reads
`X-Ksip-Stage: yes` in the invocation's private staged view. `PROTECTED`
expects the host to reject changes to Via. These fixtures do not prove that a
host enforces quotas or protects headers; the actual host tests must do so.
This is an isolated feasibility fixture, not a supported production SDK.

The separate `ksip_proxy` build tag selects an isolated proxy lab policy that
matches the Rust `proxy-lab` guest: OPTIONS returns 200; INVITEs to exact lab
URIs 100, 101 and 102 relay to Asterisk A, 110 to serial, 111 to parallel,
and 112 to redirect. All other requests receive 403. The host remains
responsible for validating and authorizing the staged decision. This tag must
not be combined with `ksip_test`; the lab policy does not enable the synthetic
host conformance methods. Unit tests cover the mappings and rejection cases;
real component execution and SIP interoperability require separate host tests.

The compiler uses `wasm-unknown` with no WASI; the guest allocator forwards
the canonical ABI realloc operation to the pinned TinyGo internal allocator.
The target uses a leaking allocator, requiring bounded, disposable instances;
it is not an implementation of reusable guest pooling. The native mock test
does not replace actual Wasmtime component and resource-lifetime tests.
