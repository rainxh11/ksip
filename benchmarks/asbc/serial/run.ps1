param(
    [ValidateSet('rust','go','csharp','kamailio')][string[]]$Targets = @('kamailio','rust','go','csharp'),
    [switch]$BuildHost
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$Targets -or ($Targets | Sort-Object -Unique).Count -ne $Targets.Count) {
    throw 'Select distinct targets'
}
if ($BuildHost) { & "$PSScriptRoot/../access/build.ps1" -OnlyHost }
foreach ($target in $Targets) {
    $target = $target.ToLowerInvariant()
    Write-Output "Testing $target"
    if ($target -eq 'kamailio') {
        & "$PSScriptRoot/reference.ps1"
        continue
    }
    $wasm = (Resolve-Path "$PSScriptRoot/../results/build/$target.wasm").Path
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges `
        --memory 1g --pids-limit 160 --tmpfs /tmp:rw,nosuid,nodev,size=128m,mode=1777 `
        -v "${PSScriptRoot}:/serial:ro" -v "${wasm}:/policy.wasm:ro" `
        ksip:bench-access /serial/native.py
}
