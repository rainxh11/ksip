#!/bin/sh
set -eu
mkdir -p /tmp/work/sdks/csharp /tmp/work/wit
for project in Sdk trial; do
    mkdir -p /tmp/work/sdks/csharp/$project
    cp /source/sdks/csharp/$project/*.cs /source/sdks/csharp/$project/*.csproj /source/sdks/csharp/$project/packages.lock.json /tmp/work/sdks/csharp/$project/
done
cp /source/sdks/csharp/trial/nuget.config /tmp/work/sdks/csharp/trial/
cp /source/wit/router.wit /tmp/work/wit/
cp /source/benchmarks/asbc/desk/csharp/RouterWorldExportsImpl.cs /tmp/work/sdks/csharp/trial/
cd /tmp/work
dotnet restore sdks/csharp/trial/trial.csproj --locked-mode
dotnet build sdks/csharp/trial/trial.csproj --no-restore --configuration Release
cp sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm /out/raw.wasm
