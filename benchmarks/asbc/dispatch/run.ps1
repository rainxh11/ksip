param(
    [ValidateSet('rust','go','csharp')][string[]]$Targets = @('rust','go','csharp'),
    [switch]$Build
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$lab = "$root/lab/dispatch-asterisk"
$image = 'ksip:bench-dispatch'
if ($Build) {
    docker build --target runtime --build-arg KSIP_FEATURES=dns-pin -t $image $root
}
$work = Join-Path "$PSScriptRoot/../results" ("dispatch-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $work | Out-Null
$work = (Resolve-Path $work).Path.Replace('\','/')
$base = Get-Content -Raw -LiteralPath "$lab/server.toml"
if (($base -split '\[routing\]').Count -ne 2) { throw 'Expected one routing table' }
if (($base -split '\[dispatcher\]').Count -ne 2) { throw 'Expected one dispatcher table' }
if ($base -match '(?m)^\s*consultation_affinity\s*=') { throw 'Unexpected consultation_affinity in base configuration' }
foreach ($target in $Targets) {
    $target = $target.ToLowerInvariant()
    $guest = (Resolve-Path "$PSScriptRoot/../results/build/$target.wasm").Path.Replace('\','/')
    $config = $base.Replace('[dispatcher]', "[dispatcher]`nconsultation_affinity = true")
    if ($target -eq 'csharp') {
        $config = $config.Replace('[routing]', "[routing]`nprofile = 'csharp-dispatch'")
    }
    Set-Content -LiteralPath "$work/$target.toml" -Value $config -Encoding utf8NoBOM
    @"
services:
  ksip:
    image: $image
    volumes:
      - type: bind
        source: '$($work.Replace("'","''"))/$target.toml'
        target: /test/server.toml
        read_only: true
      - type: bind
        source: '$($guest.Replace("'","''"))'
        target: /test/router.wasm
        read_only: true
"@ | Set-Content -LiteralPath "$work/$target.yml" -Encoding utf8NoBOM
    $compose = @('compose','-p',("ksip-" + (Split-Path $work -Leaf) + "-$target"),
                 '-f',"$lab/compose.yml",'-f',"$work/$target.yml")
    try {
        docker @compose build control-init dns probe
        docker @compose run --rm --no-deps control-init
        docker @compose up -d dns
        docker @compose up -d --wait a b
        docker @compose up -d ksip
        docker @compose run --rm --no-deps probe drain
        docker @compose run --rm --no-deps probe consultation
        docker @compose stop a
        Start-Sleep -Seconds 3
        docker @compose run --rm --no-deps probe b
        docker @compose up -d --wait a
        docker @compose run --rm --no-deps probe drain
        Write-Output "PASS $target two Asterisk targets, drain, pinned dialogs, consultation affinity and recovery"
    } catch {
        docker @compose logs --tail 40 ksip
        throw
    } finally {
        docker @compose down --volumes
    }
}
