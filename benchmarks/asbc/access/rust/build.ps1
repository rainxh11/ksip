$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$out = (New-Item -ItemType Directory -Force "$PSScriptRoot/../../results/access").FullName
docker run --rm --cpus 2 --network none -e CARGO_BUILD_JOBS=2 `
    -v "${root}/sdks/rust:/workspace/sdks/rust:ro" -v "${root}/wit:/workspace/wit:ro" `
    -v "${root}/lab/ws-upstream-policy/guest:/workspace/lab/ws-upstream-policy/guest:ro" `
    -v "${PSScriptRoot}:/workspace/benchmarks/asbc/access/rust:ro" `
    -v "${out}:/out" -v ksip-registry:/cache/cargo ksip-rust-sdk:0.1.0 sh benchmarks/asbc/access/rust/build.sh
