param(
    [Parameter(Mandatory)][ValidateSet('rust','go','csharp')][string]$Target,
    [ValidatePattern('^ksip:[a-zA-Z0-9._-]+$')][string]$ServerImage = 'ksip:bench-access'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$access = (Resolve-Path "$PSScriptRoot/..").Path
$wasm = (Resolve-Path "$access/../results/access/$Target.wasm").Path
$args = @('run','--rm','--network','none','--memory','1g','--pids-limit','160',
    '--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777',
    '-v',"${root}/scripts:/scripts:ro",'-v',"${access}:/access:ro",
    '-v',"${wasm}:/policy.wasm:ro",'-e','PYTHONPATH=/scripts:/access')
if ($Target -eq 'csharp') { $args += @('-e','KSIP_TEST_CSHARP_ACCESS=1') }
docker @args $ServerImage /access/tenants/probe.py /usr/local/bin/ksip /policy.wasm
