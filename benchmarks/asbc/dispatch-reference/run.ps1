param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$project = 'ksip-dispatch-ref-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$file = Join-Path $PSScriptRoot 'compose.yml'
function dc { docker compose -p $project -f $file @args }
function Wait-Marker($name) {
    $PSNativeCommandUseErrorActionPreference = $false
    $deadline = (Get-Date).AddSeconds(100)
    while ((Get-Date) -lt $deadline) {
        docker compose -p $project -f $file exec -T proxy sh -c "test -f /tmp/dispatch-reference/failure" 2>$null
        if ($LASTEXITCODE -eq 0) { throw 'Probe failed; see logs below' }
        docker compose -p $project -f $file exec -T proxy sh -c "test -f /tmp/dispatch-reference/$name" 2>$null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 250
    }
    throw "Timeout waiting for $name"
}
try {
    dc up -d --wait a b
    dc up -d proxy
    dc exec -T proxy sh -c 'for n in 1 2 3 4 5 6 7 8 9 10; do kamcmd core.version >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'
    dc exec -d proxy sh -c 'python3 -u /fixture/probe.py > /tmp/dispatch-reference.log 2>&1'
    Wait-Marker 'stop.request'
    dc stop a
    dc exec -T proxy touch /tmp/dispatch-reference/stop.done
    Wait-Marker 'start.request'
    dc up -d --wait a
    dc exec -T proxy touch /tmp/dispatch-reference/start.done
    Wait-Marker 'success'
    dc exec -T proxy cat /tmp/dispatch-reference.log
} catch {
    $PSNativeCommandUseErrorActionPreference = $false
    docker compose -p $project -f $file exec -T proxy cat /tmp/dispatch-reference.log
    docker compose -p $project -f $file logs --no-color --tail 80 proxy
    throw
} finally {
    $PSNativeCommandUseErrorActionPreference = $false
    docker compose -p $project -f $file down --volumes --remove-orphans
}

