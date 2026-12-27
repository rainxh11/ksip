param(
    [ValidateSet('rust','go','csharp')][string]$Guest = 'rust',
    [int]$Calls = 200,
    [int]$Rate = 5,
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Label,
    [string]$Component = "$PSScriptRoot/../results/build/$Guest.wasm",
    [string]$Binary = "$PSScriptRoot/output/ksip-symbols"
)
$ErrorActionPreference = 'Stop'
if ($Calls -lt 1 -or $Calls -gt 500 -or $Rate -lt 1 -or $Rate -gt 20) { throw 'Calls must be 1..500 and rate 1..20' }
$docker = @('--context','desktop-linux')
$project = 'ksip-asbc-profile-isolated'
$compose = @('-p',$project,'-f',"$PSScriptRoot/compose.yml")
$runtime = "$PSScriptRoot/output/runtime"
$directory = if ($Label) { "$Guest-$Label" } else { $Guest }
$result = "$PSScriptRoot/output/$directory"
if (!(Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "Missing symbol-bearing Linux binary: $Binary" }
if (!(Test-Path -LiteralPath $Component -PathType Leaf)) { throw 'Benchmark guest missing' }
if (docker @docker compose @compose ps -q 2>$null) { throw 'Profiling project already running' }
New-Item -ItemType Directory -Force $runtime,$result | Out-Null
Get-ChildItem -LiteralPath $runtime -File | Remove-Item -Force
Copy-Item -LiteralPath $Binary -Destination "$runtime/ksip"
Copy-Item -LiteralPath $Component -Destination "$runtime/router.wasm"
foreach ($entry in @(@("../config/$Guest.conf",'server.toml'),@('../config/pjsip.conf','pjsip.conf'),@('../scenarios/answer.xml','answer.xml'))) {
    (Get-Content -Raw -LiteralPath "$PSScriptRoot/$($entry[0])").Replace('172.30.197.', '172.29.241.') | Set-Content -NoNewline -LiteralPath "$runtime/$($entry[1])"
}
try {
    docker @docker compose @compose up -d --wait --wait-timeout 180
    if ($LASTEXITCODE) { throw 'Lab startup failed' }
    $ready = $false
    # Compiling a large NativeAOT guest under instruction instrumentation can
    # take several minutes. Keep that work outside the SIPp measurement.
    for ($i = 0; $i -lt 420; $i++) {
        $log = docker @docker compose @compose logs --no-color proxy 2>&1 | Out-String
        if ($log -match 'listening|UDP listener|server started') { $ready = $true; break }
        if (!(docker @docker compose @compose ps -q proxy)) { break }
        Start-Sleep -Seconds 1
    }
    if (!$ready) { throw 'Proxy readiness not observed; inspect proxy log' }
    docker @docker compose @compose exec -T proxy callgrind_control --dump=cold
    if ($LASTEXITCODE) { throw 'Cold dump failed' }
    docker @docker compose @compose exec -T proxy callgrind_control -z
    if ($LASTEXITCODE) { throw 'Counter reset failed' }
    $start = [DateTime]::UtcNow.ToString('o')
    @{ guest=$Guest; calls=$Calls; rate=$Rate; start_utc=$start; state='running' } | ConvertTo-Json | Set-Content -LiteralPath "$result/run.json"
    $text = docker @docker compose @compose exec -T driver sipp 172.29.241.10:5060 -i 172.29.241.20 -p 5061 -sf /answer.xml -m $Calls -r $Rate -timeout 180s -timeout_error -nostdin 2>&1 | Out-String
    $code = $LASTEXITCODE
    $end = [DateTime]::UtcNow.ToString('o')
    $text | Set-Content -LiteralPath "$result/sipp.log"
    @{ guest=$Guest; calls=$Calls; rate=$Rate; start_utc=$start; end_utc=$end; exit_code=$code } | ConvertTo-Json | Set-Content -LiteralPath "$result/run.json"
    docker @docker compose @compose exec -T proxy callgrind_control --dump=steady
    if ($LASTEXITCODE) { throw 'Steady dump failed' }
    docker @docker compose @compose exec -T proxy sha256sum /usr/local/bin/ksip /lab/router.wasm |
        Set-Content -LiteralPath "$result/hashes.txt"
    if ($LASTEXITCODE) { throw 'Profile hash collection failed' }
    if ($code -ne 0 -or $text -notmatch "Successful call\s*\|\s*\d+\s*\|\s*$Calls\b" -or $text -notmatch 'Failed call\s*\|\s*\d+\s*\|\s*0\b') { throw "SIPp failed: exit $code, see $result/sipp.log" }
} finally {
    docker @docker compose @compose logs --no-color proxy | Set-Content -LiteralPath "$result/proxy.log"
    docker @docker compose @compose down --volumes --remove-orphans
    Get-ChildItem -LiteralPath $runtime -Filter 'callgrind.*' | Copy-Item -Destination $result
}
