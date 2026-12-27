param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$access = (Resolve-Path "$PSScriptRoot/..").Path
docker run --rm --network none --memory 512m --pids-limit 64 --read-only `
    --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 `
    -v "${root}/scripts:/scripts:ro" -v "${access}:/access:ro" `
    -e PYTHONPATH=/scripts:/access ksip:bench-access-kamailio /access/kamailio/wire.py
