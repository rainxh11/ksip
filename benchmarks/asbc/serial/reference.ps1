$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$fixture = (Resolve-Path $PSScriptRoot).Path
docker run --rm --network none --memory 256m --pids-limit 64 --read-only `
    --tmpfs /tmp:rw,nosuid,nodev,size=16m,mode=1777 `
    -v "${fixture}:/fixture:ro" --entrypoint python3 ksip:bench-access-kamailio -Bu /fixture/check.py
