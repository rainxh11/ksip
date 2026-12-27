param(
    [Parameter(Mandatory)][ValidateSet('rust','go','csharp','kamailio')][string]$Target,
    [ValidateRange(1,5000)][int]$Calls = 30,
    [ValidateRange(1,500)][int]$Rate = 5,
    [ValidateRange(1,512)][int]$TransactionsPerFlow = 64,
    [switch]$AllowOverload,
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$RunId = 'access',
    [ValidatePattern('^ksip:[a-zA-Z0-9._-]+$')][string]$ServerImage = 'ksip:bench-access',
    [switch]$FunctionalOnly,
    [switch]$LoadOnly
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($FunctionalOnly -and $LoadOnly) { throw 'Choose either functional or load testing' }
if ($Calls / $Rate -gt 45) { throw 'Keep the offered window within 45s of the confirmed registration' }
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$common = @('run','--rm','--network','none','--memory','1g','--pids-limit','160',
    '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777',
    '-v',"${root}/scripts:/scripts:ro",'-v',"${PSScriptRoot}:/access:ro",
    '-v',"${root}/lab/parking:/lab/parking:ro",'-e','PYTHONPATH=/scripts:/access:/lab/parking')
if ($Target -eq 'kamailio') {
    if (!$LoadOnly) { & "$PSScriptRoot/kamailio/run.ps1" }
} else {
    $wasm = (Resolve-Path "$PSScriptRoot/../results/access/$Target.wasm").Path
    $common += @('-v',"${wasm}:/policy.wasm:ro")
    if ($Target -eq 'csharp') { $common += @('-e','KSIP_TEST_CSHARP_ACCESS=1') }
    if (!$LoadOnly) {
        foreach ($test in 'access_server_wire','parking_wire') {
            docker @common $ServerImage "/scripts/$test.py" /usr/local/bin/ksip /policy.wasm
        }
        docker @common $ServerImage /access/forks.py /usr/local/bin/ksip /policy.wasm
        docker @common $ServerImage /access/subscriptions.py /usr/local/bin/ksip /policy.wasm
    }
}
if ($FunctionalOnly) { return }
$folder = "$PSScriptRoot/../results/access-runs/$RunId"
New-Item -ItemType Directory -Force $folder | Out-Null
$file = "$folder/$Target.json"
if (Test-Path $file) { throw "Output already exists at $file" }
$image = if ($Target -eq 'kamailio') { 'ksip:bench-access-reference' } else { $ServerImage }
$output = @(docker @common $image /access/load.py $Target $Calls $Rate $TransactionsPerFlow)
$result = $output[-1] | ConvertFrom-Json
if ($result.target -ne $Target) { throw 'Driver returned the wrong target' }
$result | ConvertTo-Json -Depth 5 | Set-Content $file
$result
if (!$result.clean -and !$AllowOverload) { throw 'Access trial failed' }
