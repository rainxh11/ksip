param(
    [int[]]$Rates = @(5, 10, 20),
    [int]$Trials = 2,
    [int]$Calls = 30,
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss')
)
$ErrorActionPreference = 'Stop'
if ($Trials -lt 2 -or $Calls -lt 1 -or @($Rates | Where-Object { $_ -lt 1 }).Count) {
    throw 'Use at least two trials and positive rates and calls'
}
if ($RunId -notmatch '^[a-zA-Z0-9_-]+$') { throw 'Invalid RunId' }
foreach ($rate in $Rates) {
    for ($trial = 1; $trial -le $Trials; $trial++) {
        $destination = Join-Path $PSScriptRoot "results/runs/$RunId-r${rate}-t${trial}"
        if (Test-Path -LiteralPath $destination) { throw "RunId already exists: $destination" }
    }
}
$targets = @('kamailio', 'rust', 'go', 'csharp')
foreach ($rate in $Rates) {
    for ($trial = 1; $trial -le $Trials; $trial++) {
        # Rotate order to reduce systematic first/last bias.
        for ($index = 0; $index -lt $targets.Count; $index++) {
            $target = $targets[($index + $trial - 1) % $targets.Count]
            Write-Host "Running ${target}: $rate calls/s, trial $trial"
            & "$PSScriptRoot/run.ps1" -Target $target -Rate $rate -Calls $Calls -RunId "$RunId-r${rate}-t${trial}"
        }
    }
}
Write-Host "Results: $PSScriptRoot/results/runs/$RunId-r<rate>-t<trial>/<target>/result.json"
