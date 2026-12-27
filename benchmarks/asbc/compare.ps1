# PowerShell 7. Keep the four targets sequential on the same Docker host.
[CmdletBinding()]
param(
    [ValidateSet('kamailio','rust','go','csharp')]
    [string[]]$Targets = @('kamailio','rust','go','csharp'),
    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$RunId = ('compare-' + [guid]::NewGuid().ToString('N')),
    [switch]$Extended
)
$ErrorActionPreference = 'Stop'
if (!$Targets -or ($Targets | Sort-Object -Unique).Count -ne $Targets.Count) {
    throw 'Select distinct targets'
}
$results = Join-Path $PSScriptRoot 'results'
foreach ($stage in 'comparison','runs','functional') {
    if (Test-Path -LiteralPath "$results/$stage/$RunId") { throw 'Choose a new run ID' }
}
foreach ($name in $Targets) {
    if (Test-Path -LiteralPath "$results/directory/$RunId-$($name.ToLowerInvariant())") { throw 'Choose a new run ID' }
}
$out = New-Item -ItemType Directory -Path "$results/comparison/$RunId" -Force
Write-Host "Run $RunId"
$rows = foreach ($name in $Targets) {
    $target = $name.ToLowerInvariant()
    Write-Host "Measuring UDP $target"
    & "$PSScriptRoot/run.ps1" -Target $target -Calls 30 -Rate 10 -RunId $RunId -CheckHealth -CheckOptions -Image ksip:bench-access-native | Out-Host
    $udp = Get-Content -Raw -LiteralPath "$results/runs/$RunId/$target/result.json" | ConvertFrom-Json
    if ($udp.target -ne $target -or $udp.calls -ne 30 -or $udp.stats_samples -lt 1) {
        throw "Invalid UDP report for $target"
    }
    Write-Host "Measuring registered access $target"
    & "$PSScriptRoot/access/directory/run.ps1" -Combined -Targets $target -Calls 100 -Rate 20 -RunId "$RunId-$target" | Out-Host
    $ws = Get-Content -Raw -LiteralPath "$results/directory/$RunId-$target/$target.json" | ConvertFrom-Json
    if (!$ws.clean -or $ws.successful -ne 100 -or $ws.peak_pss_mib -le 0) {
        throw "Invalid access report for $target"
    }
    [pscustomobject]@{
        target = $target
        udp_requests_s = [math]::Round($udp.sink_requests_per_second, 2)
        udp_memory_samples = $udp.memory_usage_samples -join ', '
        ws_requests_s = $ws.requests_s
        ws_peak_pss_mib = $ws.peak_pss_mib
    }
}
$rows | Export-Csv -LiteralPath "$out/measurements.csv" -NoTypeInformation
$rows | Format-Table | Out-Host
if ($Extended) {
    foreach ($target in $Targets) {
        & "$PSScriptRoot/extended.ps1" -Target $target -RunId $RunId -Image ksip:bench-access-native
        & "$PSScriptRoot/access/run.ps1" -Target $target -FunctionalOnly
        & "$PSScriptRoot/access/delivery/run.ps1" -Target $target
        if ($target -eq 'kamailio') {
            & "$PSScriptRoot/desk-reference/run.ps1"
            & "$PSScriptRoot/dispatch-reference/run.ps1"
        } else {
            & "$PSScriptRoot/desk/run.ps1" -Target $target -ServerImage ksip:bench-access-native
            & "$PSScriptRoot/dispatch/run.ps1" -Targets $target
        }
    }
    & "$PSScriptRoot/serial/run.ps1" -Targets $Targets
    & "$PSScriptRoot/media/run.ps1" -Targets $Targets
    & "$PSScriptRoot/media/bridge/run.ps1" -Targets $Targets -Integrated
    & "$PSScriptRoot/media/bridge/run.ps1" -Targets $Targets -Translated
}
& "$PSScriptRoot/media/bridge/run.ps1" -Targets $Targets -RelayWebRTC
"PASS run=$RunId targets=$($Targets -join ',') extended=$($Extended.IsPresent)" |
    Tee-Object -FilePath "$out/completed.txt"
