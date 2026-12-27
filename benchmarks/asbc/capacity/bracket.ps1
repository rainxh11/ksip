param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Run,
    [string]$Image = 'ksip:benchmark-local',
    [ValidateRange(0,32768)][int]$MaxTransactions = 0,
    [ValidateRange(0,1000)][int]$PeerRequestRate = 0,
    [ValidateRange(0,512)][int]$KamailioSharedMiB = 0,
    [ValidateRange(65,600)][int]$Seconds = 70,
    [ValidateRange(0,20000)][int]$StartRate = 0,
    [ValidateRange(1,10)][int]$Steps = 5,
    [ValidateSet('kamailio','rust','go','csharp')][string[]]$Targets = @('rust','go','csharp','kamailio')
)
$ErrorActionPreference = 'Stop'
# Bound the search. A failed offer is evidence, a failed harness stops the sweep.
$initial = @{kamailio=400; rust=100; go=100; csharp=30}
foreach ($target in $Targets) {
    $rate = if ($StartRate) { $StartRate } else { $initial[$target] }
    $low = 0
    $high = $null
    for ($i = 0; $i -lt $Steps; $i++) {
        & "$PSScriptRoot/run.ps1" -Run $Run -Targets $target -Image $Image -Rates $rate -Seconds $Seconds `
            -MaxTransactions $MaxTransactions -PeerRequestRate $PeerRequestRate -KamailioSharedMiB $KamailioSharedMiB
        $row = Get-Content -Raw "$PSScriptRoot/../results/capacity/$Run/$target-$rate/result.json" | ConvertFrom-Json
        if ($row.clean) { $low = $rate } else { $high = $rate }
        if ($null -eq $high) {
            $rate = [Math]::Min(20000, $rate + [Math]::Max(5, [int]($rate / 4)))
        } elseif (!$low) {
            $rate = [Math]::Max(1, [int][Math]::Floor($rate * 0.75))
        } else {
            if (($high - $low) -le [Math]::Max(2, $low / 10)) { break }
            $rate = [int][Math]::Floor(($low + $high) / 2)
        }
        if ($rate -eq $row.rate) { break }
    }
    Write-Output "$target highest clean offer $low, next tested failure $high"
}
