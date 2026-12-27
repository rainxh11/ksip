param(
    [ValidateSet('rust','go','csharp','kamailio')][string[]]$Targets = @('rust','go','csharp','kamailio'),
    [switch]$OnlyHost
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
if ($OnlyHost -or ($Targets -ne 'kamailio')) {
    docker build --target runtime --build-arg KSIP_FEATURES=browser-edge -t ksip:bench-access-native $root
    docker build --target candidate -f "$PSScriptRoot/Dockerfile" -t ksip:bench-access "$PSScriptRoot"
}
if (!$OnlyHost) {
    foreach ($language in $Targets) {
        & "$PSScriptRoot/$language/build.ps1"
        if ($language -eq 'kamailio') {
            docker build --target reference -f "$PSScriptRoot/Dockerfile" -t ksip:bench-access-reference "$PSScriptRoot"
        }
    }
}
