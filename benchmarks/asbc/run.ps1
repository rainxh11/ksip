param(
    [Parameter(Mandatory)][ValidateSet('kamailio','rust','go','csharp')][string]$Target,
    [int]$Calls = 30,
    [int]$Rate = 5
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
    $env:BENCH_PROXY_IMAGE = 'ksip:benchmark-local'
    $env:BENCH_CONFIG = '/lab/server.toml'
    $env:BENCH_COMMAND = '--config /lab/server.toml'
}
$project = 'ksip-bench-asbc'
$compose = @('compose','-p',$project,'-f',"$PSScriptRoot/compose.yml")
$output = Join-Path $PSScriptRoot "results/$Target"
New-Item -ItemType Directory -Force $output | Out-Null
Set-Content -LiteralPath "$output/memory.jsonl" -Value ''
Remove-Item -LiteralPath "$output/result.json" -ErrorAction SilentlyContinue
try {
    docker @compose up -d --wait --wait-timeout 90
    if ($LASTEXITCODE -ne 0) { throw 'Compose startup failed' }
    $id = (docker @compose ps -q proxy).Trim()
    if (!$id) { throw 'Proxy container missing' }
    Start-Sleep -Seconds 1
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
    foreach ($scenario in @('deny','answer')) {
        $count = if ($scenario -eq 'deny') { 1 } else { $Calls }
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $text = docker @compose exec -T driver sipp 172.30.197.10:5060 -i 172.30.197.20 -p 5061 -sf "/scenarios/$scenario.xml" -m $count -r $Rate -timeout 60s -timeout_error -nostdin 2>&1 | Out-String
        $code = $LASTEXITCODE
        $watch.Stop()
        $text | Set-Content -LiteralPath "$output/$scenario.log"
        if ($code -ne 0 -or $text -notmatch "Successful call\s*\|\s*\d+\s*\|\s*$count\b" -or $text -notmatch 'Failed call\s*\|\s*\d+\s*\|\s*0\b') { throw "$scenario failed with exit $code; see $output/$scenario.log" }
        if ($scenario -eq 'answer') {
            $result = [ordered]@{ target=$Target; calls=$Calls; offered_calls_per_second=$Rate; elapsed_seconds=$watch.Elapsed.TotalSeconds; successful_calls_per_second=($Calls/$watch.Elapsed.TotalSeconds); successful_requests_per_second=(3*$Calls/$watch.Elapsed.TotalSeconds); note='Three completed requests per call: INVITE, ACK, BYE; includes SIPp startup and drain.' }
        }
    }
    $capture = docker @compose logs --no-color capture | Out-String
    $capture | Set-Content -LiteralPath "$output/capture.log"
    if ($capture -notmatch 'CAPTURE_READY' -or $capture -match 'DENIED_INVITE|UNTRUSTED_INVITE') { throw 'Upstream denial capture assertion failed' }
    foreach ($method in @('INVITE','ACK','BYE')) {
        if ([regex]::Matches($capture, "ALLOWED_$method").Count -ne $Calls) { throw "Unexpected upstream $method count" }
    }
    $result | ConvertTo-Json | Set-Content -LiteralPath "$output/result.json"
} finally {
    if ($sampler) { Stop-Job $sampler; Remove-Job $sampler }
    docker @compose logs --no-color | Set-Content -LiteralPath "$output/containers.log"
    docker @compose down --volumes --remove-orphans
}
