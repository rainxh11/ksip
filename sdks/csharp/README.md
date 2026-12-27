# Experimental C# routing SDK

Choose `csharp-clock` for local diagnostic replies, `csharp-proxy` for
stateful UDP routing, [`csharp-media`](../../benchmarks/asbc/media/README.md)
for fixed UDP routing with RTPengine, or `csharp-access` for a browser-edge component with
mobile policy. All require an explicit host profile. The default strict
linker rejects clock imports. These profiles are experimental.

The access profile requires a browser-edge server build, WebSocket access,
at most two workers, queue and pending capacities of at most 16 and a
component exporting the router plus all three interfaces in
`wit/deferred/policy.wit`. It disables guest edits, service calls and reload.
The diagnostic and proxy examples below only export the original router.
See [the access decision](../../docs/adr/csharp.md) for the host boundary.
With a combined fixture granting `m-alice.blue@local.sip`, run the following
inside the Linux Forge development container.

```sh
forge run --locked -p ksip-runtime --bin failure_conformance -- --csharp-access-deferred /path/to/fixture.wasm
```

## Build the Docker tools and diagnostic guest

From the repository root on a Linux Docker host, build the two project-specific development images and the test artifact:

```sh
docker build --target dev -t ksip-dev:0.2.2 .
docker build -f sdks/csharp/Dockerfile -t ksip-csharp-dev:0.1.0 .
docker volume create ksip-csharp-nuget
docker volume create ksip-wasi-virt-bin
docker run --rm --memory 4g --cpus 4 -v "$(pwd):/workspace" -v ksip-csharp-nuget:/root/.nuget/packages -w /workspace ksip-csharp-dev:0.1.0 sh sdks/csharp/build-guest.sh
docker run --rm --memory 4g --cpus 4 -v "$(pwd):/workspace:ro" -v ksip-wasi-virt-bin:/tools -e WASI_VIRT_OUT=/tools/wasi-virt -w /workspace ksip-dev:0.2.2 sh sdks/csharp/build-wasi-virt.sh
docker run --rm --memory 3g --cpus 4 -v "$(pwd):/workspace" -v ksip-wasi-virt-bin:/tools -e WASI_VIRT=/tools/wasi-virt -e KSIP_CSHARP_ALLOW_CLOCKS=1 -w /workspace ksip-dev:0.2.2 sh sdks/csharp/compose.sh
```

The resulting file is `artifacts/csharp-clock.wasm`. This is a test guest: `build-guest.sh` enables the deliberately trapping TRAP method. Omit `-p:KsipTestTrap=true` when building a non-test guest. Native mock tests run in the same image with `docker run --rm --network none -v "$(pwd):/workspace" -w /workspace/sdks/csharp ksip-csharp-dev:0.1.0 dotnet run --project Tests/Ksip.Sdk.Tests.csproj --configuration Release`. `bin` and `obj` are disposable outputs, not source. Bindings are generated from the checked-in `wit/router.wit`; do not edit them.

The .NET image pins SDK 10.0.100 and verifies the SHA-256 of WASI SDK 29.0. NuGet dependencies are locked with content hashes; componentize-dotnet is 0.8.0-preview00011, wit-bindgen 0.58.0 and NativeAOT LLVM 10.0.0-rc.1.26306.1. The Rust build uses Forge v0.2.2 and a pinned wasi-virt source commit. The SDK and adapter downloads require network access when building.

## Build the stateful proxy guest

With the images and tool volumes above, run from the repository root.
The proxy build uses a temporary source tree, runs the native mock tests
and disables the diagnostic TRAP method.

```sh
docker run --rm --memory 4g --cpus 4 -v "$(pwd):/workspace" -v ksip-csharp-nuget:/root/.nuget/packages -w /workspace ksip-csharp-dev:0.1.0 sh sdks/csharp/build-guest.sh proxy
docker run --rm --network none -v "$(pwd):/workspace" -v ksip-wasi-virt-bin:/tools:ro -e WASI_VIRT=/tools/wasi-virt -w /workspace ksip-dev:0.2.2 sh sdks/csharp/compose.sh proxy
docker run --rm -v "$(pwd):/workspace" -w /workspace ksip-dev:0.2.2 forge run --locked -p ksip-runtime --bin proxy_conformance -- --csharp artifacts/csharp-proxy.wasm
docker build -t ksip:lab .
KSIP_CSHARP_SERVER_IMAGE=ksip:lab KSIP_CSHARP_PROXY_COMPONENT="$(pwd)/artifacts/csharp-proxy.wasm" sh lab/csharp/proxy-run.sh
```

The deployable lab file is `artifacts/csharp-proxy.wasm`. The raw file is
an intermediate. The [sample policy](Sdk/Router.cs) returns a typed
`Respond` or `Relay`. It maps six exact INVITE URIs to logical targets,
including `sip:112@sip.lab.invalid` to `sip:112@redirect.invalid`,
answers OPTIONS and rejects unknown requests. Native code checks the peer
and destination and owns every send, transaction, ACK and CANCEL.
The [example configuration](../../lab/csharp/proxy-asterisk.toml) pins
one trusted ingress and one upstream, with an optional second upstream for
serial or parallel calls. See the [packet tests](../../lab/csharp/README.md).

## Limits

All C# profiles allow monotonic `now` and `resolution`. Wall-clock and
poll calls trap. Neither exposes the host filesystem, environment, sockets
or stdio. The .NET GC needs a monotonic clock during initialization.
Each invocation has 128 MiB aggregate memory, 100 million fuel and a
500 ms epoch deadline. All profiles allow at most two workers and forbid
staged edits. The proxy also limits the queue to 16 and excludes reload,
services, registration, stream transports, dynamic dispatch and native
media control. See the [decision record](../../docs/adr/csharp.md).
