param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$access = (Resolve-Path "$PSScriptRoot/..").Path
docker run --rm --network none --memory 512m --pids-limit 64 --read-only `
    --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 `
    -v "${root}/scripts:/scripts:ro" -v "${access}:/access:ro" `
    -v "${root}/lab/parking:/lab/parking:ro" `
    -e PYTHONPATH=/scripts:/access:/lab/parking:/access/tenants `
    ksip:bench-access-reference /access/tenants/reference.py
