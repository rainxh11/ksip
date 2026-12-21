#!/bin/sh
set -eu
# Run at repository root inside the pinned .NET Linux image.
dotnet restore sdks/csharp/trial/trial.csproj --locked-mode
dotnet build sdks/csharp/trial/trial.csproj --no-restore --configuration Release -p:KsipTestTrap=true
