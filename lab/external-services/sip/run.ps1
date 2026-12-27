param(
    [switch] $Control,
    [switch] $Outage,
    [switch] $Pressure,
    [switch] $Soak,
    [switch] $Managed,
    [switch] $Continuation,
    [switch] $Observe
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($Soak) { $Pressure = $true }
if (($Control -and ($Outage -or $Pressure)) -or ($Outage -and $Pressure)) { throw 'Choose a single test profile' }
if ($Continuation -or $Observe) { $Managed = $true }
if ($Managed -and ($Control -or $Pressure -or $Outage)) { throw 'Choose a single test profile' }
$base = (Resolve-Path "$PSScriptRoot/../infra").Path
$project = 'ksip-io-sip-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$compose = @('compose','-p',$project,'--project-directory',$base)
if (!$Control) { $compose += @('-f',"$base/compose.yml") }
$compose += @('-f',"$PSScriptRoot/compose.yml")
$profile = if ($Control) { 'control' } else { 'guest' }
$compose += @('-f',"$PSScriptRoot/$profile.yml")
if ($Managed) { $compose += @('-f',"$PSScriptRoot/managed.yml") }
if ($Observe) { $compose += @('-f',"$PSScriptRoot/observe.yml") }
docker @compose --profile probe config -q
try {
    docker @compose up -d --wait --wait-timeout 90
    $flags = @()
    if ($Outage) { $flags += @('-e','OUTAGE=1') }
    if ($Continuation) { $flags += @('-e','CONTINUATION=1') }
    if ($Pressure) {
        $flags += @('-e','PRESSURE=1')
        if ($Soak) { $flags += @('-e','SOAK=1') }
        $router = docker @compose ps -q router
        docker @compose exec -T -d -e "SOAK=$([int]$Soak.IsPresent)" router python3 -B /sip/drain.py
    }
    docker @compose run --rm -T --no-deps @flags caller
    if ($Managed) {
        $value = docker @compose exec -T business-redis sh -ec 'REDISCLI_AUTH=$(cat /private/inspect) redis-cli --no-auth-warning --raw --user inspector get ksip:managed'
        if ($value -ne '2') { throw 'Unexpected Redis increment count' }
        $sql = "SELECT COALESCE(SUM(calls),0) FROM pg_stat_statements WHERE userid='ksip_service'::regrole AND query ILIKE '%FROM customers WHERE username%'"
        $queries = docker @compose exec -T business-postgres psql -U lab_admin -d ksip_lab -XAt -v ON_ERROR_STOP=1 -c $sql
        if ($queries -ne '2') { throw "Expected two managed customer lookups, got $queries" }
        Write-Output 'PASS two managed SQL lookups and two Redis increments'
    }
    if ($Pressure) {
        $result = docker inspect --format '{{.State.ExitCode}} {{.State.Status}}' $router
        if ($result -ne '0 exited') { throw "Drain failed with $result" }
        Write-Output 'PASS router exited cleanly'
    }
    if ($Outage) {
        $metrics = docker @compose exec -T router bash -ec 'exec 3<>/dev/tcp/127.0.0.1/19400; printf "GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3; cat <&3'
        $metrics | Where-Object { $_ -match '^ksip_(otel_(dropped|queued)|hep_(attempted|sent|retained|bytes)) ' }
        if (!($metrics -match '^ksip_otel_dropped [1-9]') -or !($metrics -match '^ksip_hep_retained 0$') -or !($metrics -match '^ksip_otel_queued 0$')) {
            throw 'No evidence of trace loss and queue drain'
        }
    }
    $lines = docker @compose logs --no-color router
    if ($lines -match 'DO_NOT_EXPORT_THIS|billing\.internal|/v1/customers|ksip_service|ksip_guest') {
        throw 'Sensitive router log marker detected'
    }
    Write-Output 'PASS router log marker scan'
} finally {
    docker @compose --profile probe down --volumes --timeout 5
}
