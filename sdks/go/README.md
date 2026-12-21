# Go routing feasibility fixture

Build and run all Go checks in Linux Docker from the repository root:

```sh
docker build -f sdks/go/Dockerfile -t ksip-go-sdk:0.1 .
docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1
```

This generates bindings from the repository WIT, runs native policy tests,
builds `artifacts/go.wasm`, validates it and prints its component interface.
The build selects the `ksip_test` tag so method `TRAP` deliberately traps for
host conformance; without that tag, this method receives the normal 405 reply.
This is an isolated feasibility fixture, not a supported production SDK.

The compiler uses `wasm-unknown` with no WASI; the guest allocator forwards
the canonical ABI realloc operation to the pinned TinyGo internal allocator.
The target uses a leaking allocator, requiring bounded, disposable instances;
it is not an implementation of reusable guest pooling. The native mock test
does not replace actual Wasmtime component and resource-lifetime tests.
