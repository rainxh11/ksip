param(
    [ValidateSet('rust','go','csharp','kamailio')][string[]]$Targets = @('kamailio','rust','go','csharp'),
    [switch]$WebRTC,
    [switch]$Integrated,
    [switch]$Translated,
    [switch]$RelayWebRTC
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$media = (Resolve-Path "$PSScriptRoot/..").Path
if (!$Targets -or ($Targets | Sort-Object -Unique).Count -ne $Targets.Count) { throw 'Select distinct targets' }
if ($RelayWebRTC -and $Translated) { throw 'The relay profile requires a directly reachable browser' }
if ($RelayWebRTC) { $WebRTC = $true }
if ($Integrated -and ($WebRTC -or $Translated)) { throw 'The two-tenant profile uses two independent PCMU clients' }
$backup = @{}
foreach ($key in 'MEDIA_TARGET','MEDIA_IMAGE','ACCESS_IMAGE') {
    $backup[$key] = [Environment]::GetEnvironmentVariable($key)
}
try {
    foreach ($target in $Targets) {
        $env:MEDIA_TARGET = $target.ToLowerInvariant()
        $env:MEDIA_IMAGE = 'ksip:bench-access-native'
        $env:ACCESS_IMAGE = 'ksip:bench-access'
        $override = 'ksip.yml'
        if ($target -eq 'kamailio') {
            $env:MEDIA_IMAGE = 'ksip:benchmark-kamailio'
            $env:ACCESS_IMAGE = 'ksip:bench-access-reference'
            $override = 'reference.yml'
        }
        $project = 'ksip-asbc-bridge-' + [guid]::NewGuid().ToString('N')
        $dc = @('compose','-p',$project,'-f',"$media/compose.yml",'-f',"$media/$override",'-f',"$PSScriptRoot/compose.yml")
        if ($target -ne 'kamailio') { $dc += @('-f',"$PSScriptRoot/ksip.yml") }
        if ($Integrated) { $dc += @('-f',"$PSScriptRoot/integrated.yml") }
        if ($WebRTC -or $Translated) { $dc += @('-f',"$PSScriptRoot/webrtc.yml") }
        if ($Translated) { $dc += @('-f',"$PSScriptRoot/translated.yml") }
        if ($RelayWebRTC) {
            $dc += @('-f',"$PSScriptRoot/relay.yml",'-f',"$PSScriptRoot/relay-$override")
        }
        docker @dc config -q
        Write-Output "Testing $target"
        try {
            docker @dc up -d --no-build --wait --wait-timeout 45 directory rtpengine asterisk
            # A proxy can mark the relay unavailable on its first startup ping.
            docker @dc run --rm --no-deps --entrypoint python3 edge -Bc 'import relay; assert relay.ng("ping")["result"] == "pong"'
            docker @dc up -d --no-build --wait --wait-timeout 45 router
            docker @dc up -d --no-build --wait --wait-timeout 55 edge
            $id = docker @dc ps -q edge
            if (!$RelayWebRTC) { docker @dc up -d --no-build --wait --wait-timeout 20 gateway }
            docker @dc exec -T edge touch /tmp/ready
            if ($Translated) { docker @dc up -d --no-build --no-deps mapper }
            if ($WebRTC -or $Translated) {
                docker @dc up -d --no-build --no-deps browser
                $browserId = docker @dc ps -aq browser
                $browserExit = docker wait $browserId
                docker @dc logs --no-color browser
                if ($Translated) {
                    docker @dc logs --no-color mapper
                    if ($browserExit -eq '0') {
                        $mapperId = docker @dc ps -aq mapper
                        if ((docker wait $mapperId) -ne '0') { throw "$target translation failed" }
                    }
                }
                if ($browserExit -ne '0') { throw "$target browser failed" }
            }
            $exit = docker wait $id
            if ($exit -ne '0') {
                docker @dc logs --no-color gateway asterisk router |
                    Select-String -Pattern 'Everyone is busy|No route to destination|Unable to create channel|Failed to negotiate|Unable to find a codec|No matching endpoint|Unable to resolve|Unable to retrieve' |
                    ForEach-Object { Write-Output $_.Matches[0].Value }
                throw "$target call failed"
            }
        } finally {
            try { docker @dc logs --no-color edge } finally { docker @dc down -v }
        }
    }
} finally {
    foreach ($key in $backup.Keys) { [Environment]::SetEnvironmentVariable($key, $backup[$key]) }
}
