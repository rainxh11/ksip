param([Parameter(Mandatory)][string]$BinaryDirectory)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$binary = (Resolve-Path $BinaryDirectory).Path
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$results = 'control','disabled','healthy' | ForEach-Object -Parallel {
    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $true
    $path = $using:root
    $inputs = $using:binary
    docker run --rm --network none --entrypoint python3 -e "GROUP=$_" `
        -v "${path}/lab/observe-load:/lab" `
        -v "${path}/lab/observe-load/server.toml:/config/server.toml:ro" `
        -v "${path}/artifacts/proxy.wasm:/config/router.wasm:ro" `
        -v "${inputs}:/binary:ro" ksip-homer-sipp:3.7.3 -Bu /lab/paired.py `
        > "$inputs/$_.log"
    docker run --rm --network none --entrypoint python3 -v "${path}/lab/observe-load:/lab" `
        ksip-homer-sipp:3.7.3 /lab/verify.py "$_/pair-10-*" | Out-Host
    $_
} -ThrottleLimit 3
if ($results.Count -ne 3) { throw 'A comparison arm failed' }
docker run --rm --network none --entrypoint python3 -v "${root}/lab/observe-load:/lab:ro" `
    ksip-homer-sipp:3.7.3 -B /lab/compare.py
