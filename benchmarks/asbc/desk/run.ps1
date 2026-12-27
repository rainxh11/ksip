param(
    [Parameter(Mandatory)][ValidateSet('rust','go','csharp')][string]$Target,
    [string]$ServerImage = 'ksip:bench-desk-native'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path "$PSScriptRoot/../../..").Path
$out = (New-Item -ItemType Directory -Force "$repo/benchmarks/asbc/results").FullName
$work = Join-Path $out ('desk-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
$container = $null
try {
    $common = @('--rm','--cpus','1','--memory','4g')
    switch ($Target) {
        rust {
            docker run @common --network none -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/tmp/target -e CARGO_BUILD_JOBS=1 -e KSIP_DESK_OUTPUT=/out/rust.wasm `
                -v "${repo}:/work:ro" -v "${work}:/out" -v 'ksip-registry:/cache/cargo:ro' -w /work ksip-rust-sdk:0.1.0 sh lab/desk-phones/build.sh
        }
        go {
            docker run @common --network none -v "${repo}:/source:ro" -v "${work}:/out" --entrypoint sh ksip-go-sdk:benchmark /source/benchmarks/asbc/desk/go/build.sh
        }
        csharp {
            docker run @common --network none -v "${repo}:/source:ro" -v "${work}:/out" -v 'ksip-csharp-nuget:/root/.nuget/packages:ro' --entrypoint sh ksip-csharp-dev:0.1.0 /source/benchmarks/asbc/desk/csharp/build.sh
            docker run @common -v "${repo}/sdks/csharp:/workspace/sdks/csharp:ro" -v "${work}:/out" -e WASI_VIRT_OUT=/out/wasi-virt -w /workspace ksip-dev:0.2.2 sh sdks/csharp/build-wasi-virt.sh
            docker run @common --network none -v "${work}:/out" --entrypoint sh ksip-dev:0.2.2 -c '/out/wasi-virt /out/raw.wasm --allow-clocks -o /out/csharp.wasm'
            docker run @common --network none -v "${work}:/out:ro" --entrypoint wasm-tools ksip-rust-sdk:0.1.0 validate --features component-model /out/csharp.wasm
        }
    }
    $imageId = docker image inspect $ServerImage --format '{{.Id}}'
    if (-not $ServerImage.StartsWith('ksip:') -or -not $imageId) { throw 'A local KSIP server image is required' }
    $container = docker create --network none $imageId
    docker cp "${container}:/usr/local/bin/ksip" "$work/ksip"
    docker rm $container | Out-Null
    $container = $null
    $component = "$work/$Target.wasm"
    $hashes = @((Get-FileHash "$work/ksip" -Algorithm SHA256).Hash, (Get-FileHash $component -Algorithm SHA256).Hash)
    Write-Output "server=$imageId binary_sha256=$($hashes[0]) component_sha256=$($hashes[1])"
    $profile = if ($Target -eq 'csharp') { '1' } else { '0' }
    docker run @common --network none --user '10001:10001' --cap-drop ALL --read-only --tmpfs '/tmp:rw,nosuid,nodev,noexec,size=16m' `
        -e "KSIP_TEST_CSHARP_DESK=$profile" -v "${repo}/lab:/work/lab:ro" -v "${work}/ksip:/candidate:ro" -v "${component}:/policy.wasm:ro" `
        -w /work ksip-dev:0.2.2 timeout 120 python3 -Bu lab/desk-phones/probe.py /candidate /policy.wasm
    if ((docker image inspect $ServerImage --format '{{.Id}}') -ne $imageId) { throw 'Server image changed during the run' }
} finally {
    if ($container) { docker rm -f $container | Out-Null }
    Remove-Item -LiteralPath $work -Recurse -Force
}
