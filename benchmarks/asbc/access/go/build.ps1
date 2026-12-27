$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
$output = Join-Path $repo 'benchmarks/asbc/results/access'
New-Item -ItemType Directory -Force -Path $output | Out-Null
$temp = Join-Path $output ('.go-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    docker run --rm --network none --cpus 2 -v "${repo}/wit:/source/wit:ro" `
        -v "${repo}/sdks/go:/source/sdks/go:ro" -v "${PSScriptRoot}:/source/benchmarks/asbc/access/go:ro" `
        -v "${temp}:/out" --entrypoint sh ksip-go-sdk:benchmark /source/benchmarks/asbc/access/go/overlay.sh
    if ($LASTEXITCODE -ne 0) { throw "Go component build failed ($LASTEXITCODE)" }
    Move-Item -LiteralPath (Join-Path $temp 'access.wasm') -Destination (Join-Path $output 'go.wasm') -Force
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
