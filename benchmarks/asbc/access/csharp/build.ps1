$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot/../../../..").Path
$output = Join-Path $repo 'benchmarks/asbc/results/access'
New-Item -ItemType Directory -Force $output | Out-Null
$work = Join-Path $output ("csharp-build-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker failed with exit code $LASTEXITCODE" }
}
try {
    Invoke-Docker run --rm --memory 4g --cpus 2 -v "${repo}/wit:/source/wit:ro" `
        -v "${repo}/sdks/csharp:/source/sdks/csharp:ro" -v "${PSScriptRoot}:/source/benchmarks/asbc/access/csharp:ro" `
        -v "${work}:/out" -v ksip-csharp-nuget:/root/.nuget/packages --entrypoint sh ksip-csharp-dev:0.1.0 /source/benchmarks/asbc/access/csharp/build-guest.sh
    Invoke-Docker run --rm --memory 4g --cpus 2 -v "${repo}/sdks/csharp:/workspace/sdks/csharp:ro" -v "${work}:/out" -e WASI_VIRT_OUT=/out/wasi-virt -w /workspace ksip-dev:0.2.2 sh sdks/csharp/build-wasi-virt.sh
    Invoke-Docker run --rm --network none --memory 4g --cpus 2 -v "${work}:/out" --entrypoint sh ksip-dev:0.2.2 -c '/out/wasi-virt /out/raw.wasm --allow-clocks -o /out/csharp.wasm'
    Invoke-Docker run --rm --network none --memory 4g --cpus 2 -v "${work}:/out:ro" --entrypoint wasm-tools ksip-rust-sdk:0.1.0 validate --features component-model /out/csharp.wasm
    Copy-Item -LiteralPath "$work/csharp.wasm" -Destination "$output/csharp.wasm" -Force
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
