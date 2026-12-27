$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$project = 'ksip-registration-' + [guid]::NewGuid().ToString('N').Substring(0,10)
$rotation = Join-Path $PSScriptRoot '../rotation/compose.yml'
$overlay = Join-Path $PSScriptRoot 'compose.yml'
$dc = @('compose','-p',$project,'-f',$rotation,'-f',$overlay)
try {
    docker @dc up -d --wait --wait-timeout 60 first blue
    docker @dc run --rm -T --no-deps caller
} catch {
    docker @dc logs --tail 20 blue first
    throw
} finally {
    docker @dc --profile registration --profile test down --volumes --timeout 3
}
