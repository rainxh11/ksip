# C# feasibility SDK

The C# component is supported only by an explicitly enabled diagnostic profile. Native mocks passed and the actual compiled component passed OPTIONS, unknown-method, test trap, recovery and invalid-initialization fixtures in the restricted Wasmtime host. The packaged SIPp lab also passed these routing and recovery checks on the isolated network. This is feasibility evidence, not production readiness.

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

The stock host profile denies WASI imports. The explicit C# profile permits only monotonic `now` and `resolution`; wall-clock and poll are linked as traps, with no host filesystem, environment, socket or stdio access. Its diagnostic limits are 128 MiB aggregate memory, 100 million fuel and a 500 ms epoch deadline; configuration permits at most two workers and rejects staged edits and proxy mode. The adapter-enabled component still imports the clock and poll interfaces, so use it only with that profile. The deny-all composition has no WASI imports but traps on .NET GC initialization when it requests a monotonic clock. See `docs/adr/csharp.md` for the full measured limitations and `lab/csharp/README.md` for the isolated packaged lab.
