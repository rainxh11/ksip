#!/bin/sh
set -eu
mkdir -p /tmp/work/sdks/csharp /tmp/work/wit/deferred/deps/routing
for project in Sdk trial; do
    mkdir -p /tmp/work/sdks/csharp/$project
    cp /source/sdks/csharp/$project/*.cs /source/sdks/csharp/$project/*.csproj /source/sdks/csharp/$project/packages.lock.json /tmp/work/sdks/csharp/$project/
done
cp /source/sdks/csharp/trial/nuget.config /tmp/work/sdks/csharp/trial/
cp /source/wit/router.wit /tmp/work/wit/deferred/deps/routing/
cp /source/wit/deferred/policy.wit /tmp/work/wit/deferred/
cat >> /tmp/work/wit/deferred/policy.wit <<'WIT'
world combined {
    include ksip:routing/router@0.1.0;
    export policy;
    export late-fork;
    export live-fork;
}
WIT
cp /source/benchmarks/asbc/access/csharp/RouterWorldExportsImpl.cs /tmp/work/sdks/csharp/trial/
sed -i 's|../../../wit" World="router|../../../wit/deferred" World="combined|' /tmp/work/sdks/csharp/trial/trial.csproj
cd /tmp/work
dotnet restore sdks/csharp/trial/trial.csproj --locked-mode
dotnet build sdks/csharp/trial/trial.csproj --no-restore --configuration Release
mkdir -p sdks/csharp/access-tests
cp /source/benchmarks/asbc/access/csharp/Tests.cs /source/benchmarks/asbc/access/csharp/Tests.csproj sdks/csharp/access-tests/
dotnet run --project sdks/csharp/access-tests/Tests.csproj --configuration Release
cp sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm /out/raw.wasm
