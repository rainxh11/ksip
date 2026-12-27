param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$packages = @{
    'kamailio-websocket-modules' = '0774a311750d208ca409a16ec408895298dced5f8a7f1218b65ee35f0dfc113f'
    'kamailio-utils-modules' = '2c1ae590231b70dfc8e9d0999046a22f810bba8e80ea32b636e64381f8d74ac9'
    'kamailio-json-modules' = '56f6ccc0570d98c197e8fcd4f8443826c92edd8a8987686e0944b1cd19cd78ab'
}
New-Item -ItemType Directory -Force "$PSScriptRoot/.packages" | Out-Null
foreach ($package in $packages.Keys) {
    $file = "${package}_6.0.1-1+deb13u2_amd64.deb"
    $path = "$PSScriptRoot/.packages/$file"
    if (!(Test-Path -LiteralPath $path)) {
        Invoke-WebRequest "https://deb.debian.org/debian/pool/main/k/kamailio/$file" -OutFile $path
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() -ne $packages[$package]) {
        throw "Package checksum mismatch: $file"
    }
}
$jsonFile = 'libjson-c5_0.18+ds-1_amd64.deb'
$jsonPath = "$PSScriptRoot/.packages/$jsonFile"
if (!(Test-Path -LiteralPath $jsonPath)) {
    Invoke-WebRequest "https://deb.debian.org/debian/pool/main/j/json-c/$jsonFile" -OutFile $jsonPath
}
if ((Get-FileHash -LiteralPath $jsonPath -Algorithm SHA256).Hash.ToLower() -ne '4fbd5fb4d54c626f05d68abf38a31533fbf1bf4a87068696abe041ee9c974fe0') {
    throw 'libjson-c5 checksum mismatch'
}
docker build --network none -f "$PSScriptRoot/Dockerfile" -t ksip:bench-access-kamailio $PSScriptRoot
