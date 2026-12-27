param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Run,
    [string[]]$Targets = @('kamailio','rust','go','csharp'),
    [int[]]$Rates = @(20,100,1000),
    [ValidateRange(5,600)][int]$Seconds = 10,
    [ValidateRange(0,32768)][int]$MaxTransactions = 0,
    [ValidateRange(0,1000)][int]$PeerRequestRate = 0,
    [ValidateRange(0,512)][int]$KamailioSharedMiB = 0,
    [string]$Image = 'ksip:benchmark-local'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($PeerRequestRate -gt 0 -and $PeerRequestRate -lt 100) { throw 'PeerRequestRate must be zero or 100..1000' }
$project = "ksip-capacity-" + [guid]::NewGuid().ToString("N").Substring(0,10)
$dc = @("compose","-p",$project,"-f","$PSScriptRoot/compose.yml")
foreach ($rate in $Rates) {
    if ($rate -lt 1 -or $rate -gt 20000) { throw 'Invalid rate' }
    foreach ($target in $Targets) {
        if (Test-Path -LiteralPath "$PSScriptRoot/../results/capacity/$Run/STOP") {
            throw "Operator stopped $Run between trials"
        }
        if ($target -notin 'rust','go','csharp','kamailio') { throw 'Unknown target' }
        $env:BENCH_TARGET = $target
        $reference = $target -eq 'kamailio'
        $env:BENCH_GUEST = if ($reference) { 'rust' } else { $target }
        $env:BENCH_CONFIG = if ($reference) { '/etc/kamailio/ksip-reference.cfg' } else { '/lab/server.toml' }
        $env:BENCH_COMMAND = if ($reference) { '' } else { '--config /lab/server.toml' }
        if ($reference -and $KamailioSharedMiB) {
            $env:BENCH_COMMAND = "-m $KamailioSharedMiB"
        }
        $env:BENCH_PROXY_IMAGE = if ($reference) { 'ksip:benchmark-kamailio' } else { $Image }
        $env:CALLS = $rate * $Seconds
        $env:RATE = $rate
        $folder = "$PSScriptRoot/../results/capacity/$Run/$target-$rate"
        if (Test-Path $folder) { throw "Output already exists at $folder" }
        $env:REPORT = (New-Item -ItemType Directory $folder).FullName
        $env:PROXY_CONFIG_PATH = (Resolve-Path "$PSScriptRoot/../config/$target.conf").Path
        if (!$reference -and ($MaxTransactions -or $PeerRequestRate)) {
            $config = Get-Content -Raw -LiteralPath $env:PROXY_CONFIG_PATH
            if (!$config.Contains('[proxy]')) { throw 'Missing proxy configuration' }
            $env:PROXY_CONFIG_PATH = Join-Path $env:REPORT 'server.toml'
            $settings = '[proxy]'
            if ($MaxTransactions) { $settings += "`nmax_transactions = $MaxTransactions" }
            if ($PeerRequestRate) { $settings += "`npeer_request_rate = $PeerRequestRate" }
            $config.Replace('[proxy]', $settings) |
                Set-Content -LiteralPath $env:PROXY_CONFIG_PATH -Encoding utf8NoBOM
        }
        try {
            docker @dc up -d 2> "$folder/start.log"
            $proxy = docker @dc ps -q proxy
            $imageId = docker inspect -f '{{.Image}}' $proxy
            [ordered]@{ target=$target; image=$imageId; seconds=$Seconds; rate=$rate
                max_transactions=if ($reference) { $null } else { $MaxTransactions }
                peer_request_rate=if ($reference) { $null } else { $PeerRequestRate }
                kamailio_shared_mib=if ($reference -and $KamailioSharedMiB) { $KamailioSharedMiB } else { $null }
                started_utc=[DateTime]::UtcNow.ToString('o')
            } | ConvertTo-Json | Set-Content "$folder/metadata.json"
            $caller = docker @dc ps -qa caller
            $until = [DateTime]::UtcNow.AddSeconds($Seconds+75)
            while ((docker inspect -f '{{.State.Running}}' $caller) -eq 'true') {
                if ([DateTime]::UtcNow -gt $until) { throw 'SIPp driver expired' }
                docker stats --no-stream --format '{{json .}}' $proxy | Add-Content "$folder/stats.jsonl"
            }
            docker @dc logs --no-color caller > "$folder/driver.log"
            $rc = docker inspect -f '{{.State.ExitCode}}' $caller
            if ($rc -ne '0') { throw "Driver failed, see $folder/driver.log" }
            $result = Get-Content "$folder/result.json" -Raw | ConvertFrom-Json
            Write-Output "$target $($result | ConvertTo-Json -Compress)"
        } finally {
            docker @dc logs --no-color --tail 50 proxy > "$folder/proxy.log"
            docker @dc down -v --timeout 2 2> "$folder/stop.log"
        }
    }
}
