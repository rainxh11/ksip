param(
    [switch]$Combined,
    [ValidateSet('rust','go','csharp','kamailio')][string[]]$Targets = @('kamailio','rust','go','csharp'),
    [ValidateRange(1,5000)][int]$Calls = 100,
    [ValidateRange(1,500)][int]$Rate = 20,
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$RunId = 'directory'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$Targets -or ($Targets | Sort-Object -Unique).Count -ne $Targets.Count) { throw 'Select distinct targets' }
if ($Calls / $Rate -gt 45) { throw 'Keep the load within the confirmed binding lifetime' }
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$access = (Resolve-Path "$PSScriptRoot/..").Path
$results = "$access/../results/directory/$RunId"
if (Test-Path -LiteralPath $results) { throw 'Choose a new run ID' }
New-Item -ItemType Directory -Path $results -Force | Out-Null
$project = 'ksip-access-db-' + [guid]::NewGuid().ToString('N')
$dc = @('compose','-p',$project,'-f',"$PSScriptRoot/compose.yml")
try {
    docker @dc up -d --wait --wait-timeout 45 directory
    $shared = @('run','--rm','--network','none','--memory','1g','--pids-limit','160',
        '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777',
        '--mount',"type=volume,source=${project}_socket,target=/directory,readonly",
        '-v',"${root}/scripts:/scripts:ro",'-v',"${access}:/access:ro",
        '-v',"${root}/lab/parking:/lab/parking:ro",'-e','PYTHONPATH=/scripts:/access:/lab/parking',
        '--entrypoint','python3')
    foreach ($target in $Targets) {
        $target = $target.ToLowerInvariant()
        $spec = @('ksip:bench-access-reference')
        if ($target -ne 'kamailio') {
            $wasm = (Resolve-Path "$access/../results/access/$target.wasm").Path
            $spec = @('-v',"${wasm}:/policy.wasm:ro",'ksip:bench-access')
        }
        $mode = [int]$Combined.IsPresent
        $lines = @(docker @shared @spec -Bu /access/directory/probe.py $target $Calls $Rate $mode)
        $report = $lines[-1] | ConvertFrom-Json
        $lines | Select-Object -SkipLast 1 | ForEach-Object { Write-Output "$target $_" }
        $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$results/$target.json"
        if (!$report.clean -or $report.target -ne $target -or $report.successful -ne $Calls -or $report.combined -ne $Combined.IsPresent) {
            throw "$target completed $($report.successful)/$Calls calls"
        }
        Write-Output "$target $($report.successful)/$Calls calls, $($report.requests_s) requests/s"
    }
} finally {
    docker @dc down --volumes
}
