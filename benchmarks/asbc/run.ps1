param(
    [Parameter(Mandatory)][ValidateSet('kamailio','rust','go','csharp')][string]$Target,
    [int]$Calls = 30,
    [int]$Rate = 5,
    [ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$RunId = 'latest',
    [switch]$CheckOptions,
    [switch]$CheckHealth,
    [string]$Image = 'ksip:benchmark-local'
)
$ErrorActionPreference = 'Stop'
if ($Calls -lt 1 -or $Rate -lt 1) { throw 'Calls and Rate must be positive' }
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$env:BENCH_TARGET = $Target
$env:BENCH_COMPONENT = Join-Path $PSScriptRoot "results/build/$(if ($Target -eq 'kamailio') { 'rust' } else { $Target }).wasm"
if (!(Test-Path -LiteralPath $env:BENCH_COMPONENT)) { throw "Missing component: $env:BENCH_COMPONENT" }
if ($Target -eq 'kamailio') {
    $env:BENCH_PROXY_IMAGE = 'ksip:benchmark-kamailio'
    $env:BENCH_CONFIG = '/etc/kamailio/ksip-reference.cfg'
    $env:BENCH_COMMAND = ''
} else {
    $env:BENCH_PROXY_IMAGE = $Image
    $env:BENCH_CONFIG = '/lab/server.toml'
    $env:BENCH_COMMAND = '--config /lab/server.toml'
}
$project = 'ksip-bench-asbc'
$compose = @('compose','-p',$project,'-f',"$PSScriptRoot/compose.yml")
$output = Join-Path $PSScriptRoot "results/runs/$RunId/$Target"
New-Item -ItemType Directory -Force $output | Out-Null
if ($CheckOptions -and $Target -ne 'kamailio') {
    $settings = Get-Content -Raw -LiteralPath "$PSScriptRoot/config/$Target.conf"
    if (!$settings.Contains('[proxy]')) { throw 'Missing proxy configuration' }
    $healthConfig = Join-Path $output 'health.toml'
    $settings.Replace('[proxy]', "[proxy]`ntrusted_health_options = true") |
        Set-Content -LiteralPath $healthConfig -Encoding utf8NoBOM
    $mount = @{type='bind';source=$healthConfig;target='/lab/server.toml';read_only=$true}
    @{services=@{proxy=@{volumes=@($mount)}}} | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath "$output/health.json" -Encoding utf8NoBOM
    $compose += @('-f', "$output/health.json")
}
Set-Content -LiteralPath "$output/memory.jsonl" -Value ''
Remove-Item -LiteralPath "$output/result.json" -ErrorAction SilentlyContinue
try {
    docker @compose up -d --wait --wait-timeout 90
    if ($LASTEXITCODE -ne 0) { throw 'Compose startup failed' }
    $id = (docker @compose ps -q proxy).Trim()
    if (!$id) { throw 'Proxy container missing' }
    $ready = $false
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        if ((docker @compose logs --no-color capture | Out-String) -match 'CAPTURE_READY') { $ready = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (!$ready) { throw 'Upstream observer did not become ready' }
    $untrusted = docker @compose exec -T untrusted python3 /scenarios/untrusted.py 2>&1 | Out-String
    $untrusted | Set-Content -LiteralPath "$output/untrusted.log"
    if ($LASTEXITCODE -ne 0) { throw 'Untrusted ingress check failed' }
    $sampler = Start-Job -ArgumentList $id, "$output/memory.jsonl" -ScriptBlock {
        param($containerId, $path)
        while ($true) {
            docker stats --no-stream --format '{{json .}}' $containerId | Add-Content -LiteralPath $path
            Start-Sleep -Seconds 1
        }
    }
    $scenarios = @()
    if ($CheckOptions) { $scenarios += 'options' }
    if ($CheckHealth) { $scenarios += 'options-health' }
    $scenarios += @('deny','deny-101','answer')
    foreach ($scenario in $scenarios) {
        $count = if ($scenario -eq 'answer') { $Calls } else { 1 }
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $text = docker @compose exec -T driver sipp 172.30.197.10:5060 -i 172.30.197.20 -p 5061 -sf "/scenarios/$scenario.xml" -m $count -r $Rate -timeout 60s -timeout_error -nostdin 2>&1 | Out-String
        $code = $LASTEXITCODE
        $watch.Stop()
        $text | Set-Content -LiteralPath "$output/$scenario.log"
        if ($code -ne 0 -or $text -notmatch "Successful call\s*\|\s*\d+\s*\|\s*$count\b" -or $text -notmatch 'Failed call\s*\|\s*\d+\s*\|\s*0\b') { throw "$scenario failed with exit $code; see $output/$scenario.log" }
        if ($scenario -eq 'answer') {
            $result = [ordered]@{ target=$Target; calls=$Calls; offered_calls_per_second=$Rate; elapsed_seconds=$watch.Elapsed.TotalSeconds; successful_calls_per_second=($Calls/$watch.Elapsed.TotalSeconds) }
        }
    }
    $capture = docker @compose logs --no-color capture | Out-String
    $capture | Set-Content -LiteralPath "$output/capture.log"
    if ($capture -notmatch 'CAPTURE_READY' -or $capture -match 'DENIED_INVITE|UNTRUSTED_INVITE|OTHER_INVITE|FORWARDED_OPTIONS') { throw 'Unexpected upstream request in observer' }
    $counts = [ordered]@{}
    foreach ($method in @('INVITE','ACK','BYE')) {
        $counts[$method] = [regex]::Matches($capture, "ALLOWED_$method").Count
        if ($counts[$method] -ne $Calls) { throw "Unexpected upstream $method count: $($counts[$method]), expected $Calls" }
    }
    $result.sink_requests = $counts
    $result.sink_requests_per_second = (($counts.INVITE + $counts.ACK + $counts.BYE) / $result.elapsed_seconds)
    $result.note = 'Sink-observed requests divided by SIPp wall time, including startup and drain. SIPp verifies INVITE and BYE success; ACK has no response.'
    if ($sampler) { Stop-Job $sampler; Remove-Job $sampler; $sampler = $null }
    $samples = @(Get-Content -LiteralPath "$output/memory.jsonl" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    if ($samples.Count -eq 0) { throw 'No Docker stats samples collected' }
    $result.stats_samples = $samples.Count
    $result.cpu_percent_samples = @($samples | ForEach-Object { [double]($_.CPUPerc.TrimEnd('%')) })
    $result.memory_usage_samples = @($samples | ForEach-Object { ($_.MemUsage -split ' / ')[0] })
    $result | ConvertTo-Json | Set-Content -LiteralPath "$output/result.json"
} finally {
    if ($sampler) { Stop-Job $sampler; Remove-Job $sampler }
    docker @compose logs --no-color | Set-Content -LiteralPath "$output/containers.log"
    docker @compose down --volumes --remove-orphans
}
