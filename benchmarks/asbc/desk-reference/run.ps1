param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$fixture = (Resolve-Path $PSScriptRoot).Path
foreach ($enabled in @(0, 1)) {
    docker run --rm --network none --memory 256m --pids-limit 64 --read-only `
    --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
    -v "${root}/lab:/lab:ro" -v "${fixture}:/fixture:ro" `
    -e "DESK_FAILOVER=$enabled" --entrypoint python3 ksip:bench-access-kamailio -Bu /fixture/check.py
}
