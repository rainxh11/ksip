$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$base = (Resolve-Path "$PSScriptRoot/../infra").Path
$project = 'ksip-io-reload-' + [guid]::NewGuid().ToString('N').Substring(0,12)
$compose = @('compose','-p',$project,'--project-directory',$base,'-f',"$base/compose.yml")
foreach ($part in @('compose', 'guest', 'managed', 'reload')) {
    $compose += @('-f',"$PSScriptRoot/$part.yml")
}
docker @compose --profile probe config -q
try {
    docker @compose up -d --wait --wait-timeout 90
    docker @compose exec -T -d router python3 -B /sip/signal-reload.py
    docker @compose run --rm -T --no-deps caller
    $sql = "SELECT count(*) FROM test_reservations WHERE operation_id='once'"
    $rows = docker @compose exec -T business-postgres psql -U lab_admin -d ksip_lab -XAt -v ON_ERROR_STOP=1 -c $sql
    $sql = "SELECT COALESCE(SUM(calls),0) FROM pg_stat_statements WHERE userid='ksip_service'::regrole AND query ILIKE 'INSERT INTO test_reservations%'"
    $calls = docker @compose exec -T business-postgres psql -U lab_admin -d ksip_lab -XAt -v ON_ERROR_STOP=1 -c $sql
    if ($rows -ne '1' -or $calls -ne '1') { throw "Expected one successful insert, observed $rows rows and $calls calls" }
    Write-Output 'PASS duplicated INVITE and post-insert trap left one reservation'
    $lines = docker @compose logs --no-color router
    foreach ($entry in @('Routing generation rejected','Routing generation activated.*generation=1\b',
                          'Routing generation activated.*generation=2\b','Routing generation activated.*generation=3\b',
                          'Routing fallback started.*generation=2\b')) {
        $count = @($lines | Where-Object { $_ -match $entry }).Count
        if ($count -ne 1) { throw "Expected one event for $entry, saw $count" }
    }
    if ($lines -match 'DO_NOT_EXPORT_THIS|billing\.internal|/v1/customers|ksip_service|ksip_guest') {
        throw 'Unexpected sensitive log marker'
    }
    Write-Output 'PASS one rejected change, two signed activations and one fallback'
} finally {
    docker @compose --profile probe down --volumes --timeout 5
}
