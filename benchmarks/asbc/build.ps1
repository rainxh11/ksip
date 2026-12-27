$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$output = Join-Path $PSScriptRoot 'results/build'
New-Item -ItemType Directory -Force $output | Out-Null
function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker failed with exit code $LASTEXITCODE" }
}
Push-Location $root
try {
    Invoke-Docker build --target runtime -t ksip:benchmark-local .
    Invoke-Docker build -f lab/reference/Dockerfile -t ksip:benchmark-kamailio .
    Invoke-Docker build -f benchmarks/asbc/Dockerfile.driver -t ksip:benchmark-driver .
    Invoke-Docker build --target dev -t ksip-dev:0.2.2 .
    Invoke-Docker build -f sdks/rust/Dockerfile -t ksip-rust-sdk:0.1.0 .
    Invoke-Docker build -f sdks/go/Dockerfile -t ksip-go-sdk:benchmark .
    Invoke-Docker build -f sdks/csharp/Dockerfile -t ksip-csharp-dev:0.1.0 .
    $rust = 'set -eu; mkdir -p /tmp/work/sdks/rust /tmp/work/wit; cp /source/sdks/rust/Cargo.toml /source/sdks/rust/Cargo.lock /tmp/work/sdks/rust/; cp -r /source/sdks/rust/src /tmp/work/sdks/rust/; cp -r /source/wit/. /tmp/work/wit/; cd /tmp/work; CARGO_TARGET_DIR=/tmp/bench-target forge build --manifest-path sdks/rust/Cargo.toml --locked --release --target wasm32-unknown-unknown --features proxy-lab; wasm-tools component new /tmp/bench-target/wasm32-unknown-unknown/release/ksip_rust_router.wasm -o /out/rust.wasm; wasm-tools validate --features component-model /out/rust.wasm'
    Invoke-Docker run --rm -v "${root}:/source:ro" -v "${output}:/out" -v ksip-cache:/cache --entrypoint sh ksip-rust-sdk:0.1.0 -c $rust
    $go = 'set -eu; mkdir -p /work/sdks/go /work/wit; cp -r /source/sdks/go/. /work/sdks/go/; cp -r /source/wit/. /work/wit/; sh /work/sdks/go/build.sh; cp /work/artifacts/go-proxy.wasm /out/go.wasm'
    Invoke-Docker run --rm -v "${root}:/source:ro" -v "${output}:/out" --entrypoint sh ksip-go-sdk:benchmark -c $go
    $csharp = 'set -eu; mkdir -p /tmp/work/sdks/csharp /tmp/work/wit /tmp/work/artifacts; cp -r /source/sdks/csharp/. /tmp/work/sdks/csharp/; cp -r /source/wit/. /tmp/work/wit/; cd /tmp/work; sh sdks/csharp/build-guest.sh proxy; cp artifacts/csharp-proxy-raw.wasm /out/csharp-proxy-raw.wasm'
    Invoke-Docker run --rm --memory 4g --cpus 4 -v "${root}:/source:ro" -v "${output}:/out" -v ksip-csharp-nuget:/root/.nuget/packages --entrypoint sh ksip-csharp-dev:0.1.0 -c $csharp
    Invoke-Docker run --rm --memory 4g --cpus 4 -v "${root}:/workspace:ro" -v "${output}:/out" -v ksip-cache:/cache -e WASI_VIRT_OUT=/out/wasi-virt -w /workspace ksip-dev:0.2.2 sh sdks/csharp/build-wasi-virt.sh
    Invoke-Docker run --rm --network none -v "${output}:/out" --entrypoint sh ksip-dev:0.2.2 -c '/out/wasi-virt /out/csharp-proxy-raw.wasm --allow-clocks -o /out/csharp.wasm'
} finally {
    Remove-Item -LiteralPath "$output/wasi-virt" -ErrorAction SilentlyContinue
    Pop-Location
}
