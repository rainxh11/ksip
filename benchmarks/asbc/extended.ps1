param(
    [Parameter(Mandatory)][ValidateSet('kamailio','rust','go','csharp')][string]$Target,
    [ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$RunId = 'functional',
    [string]$Image = 'ksip:benchmark-local'
)
$ErrorActionPreference = 'Stop'
$env:BENCH_TARGET = $Target
$env:BENCH_COMPONENT = Join-Path $PSScriptRoot "results/build/$(if ($Target -eq 'kamailio') { 'rust' } else { $Target }).wasm"
if (!(Test-Path -LiteralPath $env:BENCH_COMPONENT)) { throw 'Build the baseline components first.' }
if ($Target -eq 'kamailio') {
    $env:BENCH_PROXY_IMAGE = 'ksip:benchmark-kamailio'
    $env:BENCH_CONFIG = '/etc/kamailio/ksip-reference.cfg'
    $env:BENCH_COMMAND = ''
} else {
    $env:BENCH_PROXY_IMAGE = $Image
    $env:BENCH_CONFIG = '/lab/server.toml'
    $env:BENCH_COMMAND = '--config /lab/server.toml'
}
$project = 'ksip-asbc-func-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$compose = @('compose','-p',$project,'-f',"$PSScriptRoot/compose.yml",'-f',"$PSScriptRoot/extended.yml")
$output = Join-Path $PSScriptRoot "results/functional/$RunId/$Target"
if (Test-Path $output) { throw "Refusing to overwrite $output" }
New-Item -ItemType Directory -Force $output | Out-Null
$failures = [System.Collections.Generic.List[string]]::new()
try {
    docker @compose up -d --wait --wait-timeout 90
    if ($LASTEXITCODE -ne 0) { throw 'Compose startup failed; the baseline subnet must be free.' }
    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        if ((docker @compose logs --no-color capture | Out-String) -match 'READY') { $ready = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (!$ready) { throw 'Observer did not become ready.' }
    foreach ($scenario in @('busy','cancel')) {
        $log = docker @compose exec -T driver sipp 172.30.197.10:5060 -i 172.30.197.20 -p 5061 -sf "/extended/$scenario.xml" -m 1 -r 1 -timeout 15s -timeout_error -nostdin 2>&1 | Out-String
        $code = $LASTEXITCODE
        $log | Set-Content -LiteralPath "$output/$scenario.log"
        Start-Sleep -Milliseconds 300
        $snapshot = docker @compose logs --no-color capture | Out-String
        $snapshot | Set-Content "$output/$scenario-capture.log"
        if ($code -ne 0 -or $log -notmatch 'Successful call\s*\|\s*\d+\s*\|\s*1\b' -or $log -notmatch 'Failed call\s*\|\s*\d+\s*\|\s*0\b') { $failures.Add("$scenario SIPp exit $code") }
    }
    $capture = docker @compose logs --no-color capture | Out-String
    $capture | Set-Content -LiteralPath "$output/capture.log"
    $previousId = ""
    foreach ($scenario in @('busy','cancel')) {
        $snapshot = Get-Content "$output/$scenario-capture.log" -Raw
        $seen = @($snapshot -split "`n" | Where-Object { $_ -match "REQUEST (\S+) INVITE sip:" })
        $callId = if ($seen.Count -and $seen[-1] -match "REQUEST (\S+) INVITE sip:") { $Matches[1] } else { "" }
        if (!$callId -or $callId -eq $previousId) { $failures.Add("$scenario has no distinct observed call") }
        $previousId = $callId
        $lines = @($snapshot -split "`n" | Where-Object { $callId -and $_.Contains("REQUEST $callId ") })
        $invites = @($lines | Where-Object { $_ -match ' INVITE sip:' })
        $branches = @($invites | ForEach-Object { if ($_ -match 'BRANCH (\S+)') { $Matches[1] } } | Select-Object -Unique)
        if ($invites.Count -lt 1 -or $branches.Count -ne 1 -or $branches[0] -eq '-') { $failures.Add("$scenario upstream INVITE branches=$($branches.Count) packets=$($invites.Count)") }
        if (@($lines | Where-Object { $_ -match ' ACK sip:' }).Count -lt 1) { $failures.Add("$scenario missing upstream ACK") }
        if ($scenario -eq 'cancel') {
            $cancel = @($lines | Where-Object { $_ -match ' CANCEL sip:' })
            if ($cancel.Count -lt 1 -or $branches.Count -ne 1 -or !$cancel[0].Contains("BRANCH $($branches[0])")) { $failures.Add('cancel missing or mismatched upstream CANCEL branch') }
        }
    }
    if ($failures.Count) { throw ($failures -join '; ') }
    'PASS busy cancel retransmission' | Set-Content "$output/result.txt"
} finally {
    docker @compose logs --no-color | Set-Content "$output/containers.log"
    docker @compose down --volumes --remove-orphans
}
