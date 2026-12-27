param(
    [switch]$Combined,
    [switch]$Integrated,
    [switch]$CheckTeardownLimit,
    [ValidateRange(1,512)][int]$TransactionsPerFlow = 256,
    [ValidateSet('rust','go','csharp','kamailio')][string[]]$Targets = @('kamailio','rust','go','csharp'),
    [ValidateRange(1,5000)][int]$Calls = 100,
    [ValidateRange(1,500)][int]$Rate = 20,
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$RunId = 'directory'
)
$ErrorActionPreference = 'Stop'
if ($Integrated -and $CheckTeardownLimit) { throw 'The teardown limit check requires the single-tenant profile' }
if ($Integrated) { $Combined = $true }
$driver = if ($Integrated) { 'integrated' } else { 'probe' }
$PSNativeCommandUseErrorActionPreference = $true
if (!$Targets -or ($Targets | Sort-Object -Unique).Count -ne $Targets.Count) { throw 'Select distinct targets' }
if ($CheckTeardownLimit -and (!$Combined -or $TransactionsPerFlow -ne 256 -or
    $Calls -ne 200 -or $Rate -ne 20 -or $Targets -contains 'kamailio')) {
    throw 'The teardown limit check requires -Combined -Targets csharp,go,rust -Calls 200 -Rate 20 -TransactionsPerFlow 256'
}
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
        $lines = @(docker @shared @spec -Bu "/access/directory/$driver.py" $target $Calls $Rate $mode $TransactionsPerFlow)
        $report = $lines[-1] | ConvertFrom-Json
        $lines | Select-Object -SkipLast 1 | ForEach-Object { Write-Output "$target $_" }
        $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$results/$target.json"
        if ($report.target -ne $target -or $report.combined -ne $Combined.IsPresent -or
            ($Integrated -and !$report.integrated)) {
            throw 'Invalid trial identity'
        }
        if ($CheckTeardownLimit) {
            # The failed load stays marked as such. Each admitted call needs
            # one retained INVITE and one BYE, all inside a single timer window.
            if ($report.clean -or $report.caller_exit -ne 1 -or $report.transactions_per_flow -ne 256 -or
                $report.successful -ne 128 -or $report.failed -ne 72 -or
                $report.received.INVITE -ne 128 -or $report.received.ACK -ne 128 -or $report.received.BYE -ne 128) {
                throw "$target did not preserve every admitted call through teardown"
            }
            Write-Output "$target PASS 128 complete dialogs, 72 calls excluded before reaching the browser"
            continue
        }
        if (!$report.clean -or $report.successful -ne $Calls) {
            throw "$target completed $($report.successful)/$Calls calls"
        }
        Write-Output "$target $($report.successful)/$Calls calls, $($report.requests_s) requests/s"
    }
} finally {
    docker @dc down --volumes
}
