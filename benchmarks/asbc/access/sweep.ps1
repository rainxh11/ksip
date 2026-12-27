param(
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$RunId = 'matched',
    [ValidateRange(1,5000)][int]$Calls = 100,
    [ValidateRange(1,500)][int[]]$Rates = @(5,10,20),
    [ValidateRange(1,10)][int]$Trials = 2,
    [ValidateRange(1,256)][int]$TransactionsPerFlow = 256
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (($Rates | Sort-Object -Unique).Count -ne $Rates.Count -or !$Rates) {
    throw 'Specify distinct rates'
}
if ($Calls / ($Rates | Measure-Object -Minimum).Minimum -gt 45) {
    throw 'The entire sweep must fit within 45 seconds per registration'
}
$prefix = "$PSScriptRoot/../results/access-runs/$RunId"
if (Test-Path "$prefix.tsv") { throw 'Use a fresh run ID' }
foreach ($rate in $Rates) {
    foreach ($trial in 1..$Trials) {
        if (Test-Path "$prefix-$rate-$trial") { throw 'Trial directory already exists' }
    }
}
$targets = @('kamailio','rust','go','csharp')
$failures = 0
foreach ($rate in $Rates) {
    foreach ($trial in 1..$Trials) {
        foreach ($target in $targets) {
            $id = "$RunId-$rate-$trial"
            $r = & "$PSScriptRoot/run.ps1" -Target $target -LoadOnly -Calls $Calls -Rate $rate `
                -TransactionsPerFlow $TransactionsPerFlow -RunId $id -AllowOverload
            if (!$r.clean) { $failures++ }
            $row = $r | Select-Object @{Name='trial';Expression={$trial}},target,calls,rate,transactions_per_flow,`
                successful,failed,caller_exit,elapsed_s,calls_s,requests_s,p95_ms,peak_pss_mib,samples,clean
            $row | Export-Csv "$prefix.tsv" -Delimiter "`t" -UseQuotes AsNeeded -Append -NoTypeInformation
            Write-Output "$id $target $($r.successful)/$Calls successful, clean=$($r.clean)"
        }
        [array]::Reverse($targets)
    }
}
if ($failures) { throw "$failures trials failed, see $RunId.tsv" }
