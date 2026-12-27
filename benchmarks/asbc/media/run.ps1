param(
    [ValidateSet('rust','go','csharp','kamailio')][string[]]$Targets = @('kamailio','rust','go','csharp'),
    [switch]$Build
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
if (!$Targets -or ($Targets | Sort-Object -Unique).Count -ne $Targets.Count) { throw 'Select distinct targets' }
if ($Build) {
    docker build -f "$root/lab/media/Dockerfile.rtpengine" -t ksip-rtpengine:mr26.1.1.9 $root
    docker build -f "$root/lab/media/Dockerfile.asterisk" -t ksip:bench-media-pbx $root
}
$previousTarget = $env:MEDIA_TARGET
$previousImage = $env:MEDIA_IMAGE
try {
    foreach ($target in $Targets) {
        $env:MEDIA_TARGET = $target.ToLowerInvariant()
        $env:MEDIA_IMAGE = 'ksip:bench-access-native'
        $override = 'ksip.yml'
        if ($target -eq 'kamailio') {
            $env:MEDIA_IMAGE = 'ksip:benchmark-kamailio'
            $override = 'reference.yml'
        }
        $project = 'ksip-asbc-media-' + [guid]::NewGuid().ToString('N')
        $dc = @('compose','-p',$project,'-f',"$PSScriptRoot/compose.yml",'-f',"$PSScriptRoot/$override")
        docker @dc config -q
        Write-Output "Testing $target"
        try {
            docker @dc up --no-build --wait --wait-timeout 45 rtpengine asterisk router
            docker @dc run --rm --no-deps -T probe
        } finally {
            docker @dc down -v
        }
    }
} finally {
    $env:MEDIA_TARGET = $previousTarget
    $env:MEDIA_IMAGE = $previousImage
}
