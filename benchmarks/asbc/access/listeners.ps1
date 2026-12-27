[CmdletBinding()]
param(
    [ValidateSet('rust','go','csharp')][string[]]$Targets = @('rust','go','csharp'),
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$RunId = ('listeners-' + [guid]::NewGuid().ToString('N')),
    [ValidatePattern('^ksip:[a-zA-Z0-9._-]+$')][string]$Baseline = 'ksip:bench-access-before-ntex',
    [ValidatePattern('^ksip:[a-zA-Z0-9._-]+$')][string]$Candidate = 'ksip:bench-access',
    [switch]$Reverse
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$folder = "$PSScriptRoot/../results/listeners/$RunId"
if (Test-Path -LiteralPath $folder) { throw 'Choose a new run ID' }
$images = @($Baseline,$Candidate)
$ids = @(docker image inspect --format '{{.Id}}' $Baseline $Candidate)
if ($ids.Count -ne 2 -or $ids[0] -eq $ids[1]) { throw 'Expected two distinct local images' }
New-Item -ItemType Directory -Path $folder | Out-Null
$order = if ($Reverse) { 1,0 } else { 0,1 }
$rows = foreach ($target in $Targets) {
    $wasm = (Resolve-Path "$PSScriptRoot/../results/access/$target.wasm").Path
    $common = @('run','--rm','--network','none','--memory','1g','--pids-limit','160',
        '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777',
        '-v',"${root}/scripts:/scripts:ro",'-v',"${PSScriptRoot}:/access:ro",
        '-v',"${wasm}:/policy.wasm:ro",'-e','PYTHONPATH=/scripts:/access')
    if ($target -eq 'csharp') { $common += @('-e','KSIP_TEST_CSHARP_ACCESS=1') }
    foreach ($index in $order) {
        $image = $ids[$index]
        $listener = @(docker @common $image /access/listeners.py $target)[-1] | ConvertFrom-Json
        $load = @(docker @common $image /access/load.py $target 210 30 512)[-1] | ConvertFrom-Json
        $result = [ordered]@{ name=$images[$index]; id=$image; listener=$listener; load=$load }
        $result | ConvertTo-Json -Depth 6 | Set-Content "$folder/$target-$index.json"
        if (!$load.clean -or $load.successful -ne 210 -or $listener.flows -ne 32) {
            throw "Failed $target on $image"
        }
        [pscustomobject]@{
            target=$target
            version=@('baseline','candidate')[$index]
            http_per_s=$listener.lookups.per_s
            upgrade_p95_ms=$listener.upgrades.p95_ms
            threads=$listener.threads
            pss_mib=$listener.pss_mib
            round_p95_ms=$listener.keepalive_rounds.p95_ms
            sip_per_s=$load.requests_s
            invite_p95_ms=$load.p95_ms
            peak_mib=$load.peak_pss_mib
        }
    }
}
$rows | Export-Csv -NoTypeInformation "$folder/measurements.csv"
$rows | Format-Table | Out-Host
