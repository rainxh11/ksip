$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$project = "ksip-rotate-" + [guid]::NewGuid().ToString("N").Substring(0,10)
$dc = @("compose","-p",$project,"-f","$PSScriptRoot/compose.yml")
$oldDomain = $env:CANARY_DOMAIN
$oldSecrets = $env:CANARY_SECRETS
try {
    $env:CANARY_DOMAIN = 'b.invalid'
    $env:CANARY_SECRETS = 'client-b'
    docker @dc up -d --wait --wait-timeout 60
    docker @dc run --rm -T --no-deps stale
    docker @dc run --rm -T --no-deps probe pressure
    $env:CANARY_DOMAIN = 'a.invalid'
    foreach ($phase in 'untrusted','stale','canary') {
        $env:CANARY_SECRETS = @{untrusted='client-a'; stale='mixed'; canary='client-b'}[$phase]
        docker @dc up --no-deps --force-recreate -d --wait --wait-timeout 60 green
        docker @dc run --rm -T --no-deps probe $phase
    }
    docker @dc stop blue first
    docker @dc run --rm -T --no-deps probe promoted
} catch {
    docker @dc logs --tail 12 blue green
    throw
} finally {
    $env:CANARY_DOMAIN = $oldDomain
    $env:CANARY_SECRETS = $oldSecrets
    docker @dc --profile test down --volumes --timeout 3
}
