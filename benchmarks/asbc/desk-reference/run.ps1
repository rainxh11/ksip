param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$fixture = (Resolve-Path $PSScriptRoot).Path
foreach ($mode in @('direct', 'failover', 'translated')) {
    $enabled = [int]($mode -ne 'direct')
    $translated = [int]($mode -eq 'translated')
    Write-Output "Desk reference mode=$mode"
    docker run --rm --network none --memory 256m --pids-limit 64 --read-only `
    --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
    -v "${root}/lab:/lab:ro" -v "${fixture}:/fixture:ro" `
    -e "DESK_FAILOVER=$enabled" -e "DESK_TRANSLATED=$translated" --entrypoint python3 ksip:bench-access-kamailio -Bu /fixture/check.py
}
