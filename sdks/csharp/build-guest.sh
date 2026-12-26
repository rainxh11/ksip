#!/bin/sh
set -eu
# Run at repository root inside the pinned .NET Linux image.
case "${1:-diagnostic}" in
    diagnostic) ;;
    proxy)
        # Never reuse diagnostic NativeAOT output in a relay-enabled policy.
        root=$(pwd)
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        mkdir -p "$work/wit" "$root/artifacts"
        cp wit/router.wit "$work/wit/"
        for project in Sdk trial Tests; do
            dir="sdks/csharp/$project"
            mkdir -p "$work/$dir"
            cp "$dir"/*.cs "$dir"/*.csproj "$work/$dir/"
            if [ -f "$dir/packages.lock.json" ]; then
                cp "$dir/packages.lock.json" "$work/$dir/"
            fi
        done
        cp sdks/csharp/trial/nuget.config "$work/sdks/csharp/trial/"
        cd "$work"
        dotnet restore sdks/csharp/trial/trial.csproj --locked-mode
        dotnet run --project sdks/csharp/Tests/Ksip.Sdk.Tests.csproj --configuration Release
        dotnet build sdks/csharp/trial/trial.csproj --no-restore --configuration Release \
            -p:KsipTestTrap=false -p:KsipProxyLab=true
        cp sdks/csharp/trial/bin/Release/net10.0/wasi-wasm/native/trial.wasm "$root/artifacts/csharp-proxy-raw.wasm"
        exit 0
        ;;
    *) echo 'usage: build-guest.sh [diagnostic|proxy]' >&2; exit 2 ;;
esac
dotnet restore sdks/csharp/trial/trial.csproj --locked-mode
dotnet build sdks/csharp/trial/trial.csproj --no-restore --configuration Release -p:KsipTestTrap=true
