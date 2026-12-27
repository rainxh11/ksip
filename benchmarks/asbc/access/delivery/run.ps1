param([Parameter(Mandatory)][ValidateSet('kamailio','rust','go','csharp')][string]$Target)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../../..").Path
$access = (Resolve-Path "$PSScriptRoot/..").Path
$args = @('run','--rm','--network','none','--memory','1g','--pids-limit','160','--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=128m,mode=1777','-v',"${root}/scripts:/scripts:ro",'-v',"${access}:/access:ro",'-v',"${root}/lab/parking:/lab/parking:ro",'-e','PYTHONPATH=/scripts:/access:/lab/parking')
$image = 'ksip:bench-access-kamailio'
if ($Target -ne 'kamailio') {
    $wasm = (Resolve-Path "$access/../results/access/$Target.wasm").Path
    $args += @('-v',"${wasm}:/policy.wasm:ro")
    if ($Target -eq 'csharp') { $args += @('-e','KSIP_TEST_CSHARP_ACCESS=1') }
    $image = 'ksip:bench-access'
}
docker @args $image /access/delivery/delivery.py $Target
