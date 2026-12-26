#!/bin/sh
set -eu
repo=$1
out=$2
mkdir -p "$out/Sdk" "$out/wit" "$out/Policy"
cp "$repo/sdks/csharp/Sdk/Ksip.Sdk.csproj" "$repo/sdks/csharp/Sdk/Router.cs" "$repo/sdks/csharp/Sdk/packages.lock.json" "$out/Sdk/"
cp "$repo/sdks/csharp/trial/packages.lock.json" "$out/Policy/"
cp "$repo/sdks/csharp/trial/nuget.config" "$out/nuget.config"
cp "$repo/wit/router.wit" "$out/wit/"
cp "$repo/scripts/install_forge_linux.sh" "$out/install-forge.sh"
