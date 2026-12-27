param([string]$Revision = 'HEAD')
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$output = "$PSScriptRoot/output"
$suffix = [Guid]::NewGuid().ToString('N').Substring(0,12)
$targetVolume = "ksip-asbc-profile-target-$suffix"
$dependencyVolume = "ksip-asbc-profile-deps-$suffix"
New-Item -ItemType Directory -Force $output | Out-Null
$commit = (git -C $root rev-parse --verify "$Revision^{commit}").Trim()
if ($LASTEXITCODE) { throw 'Invalid revision' }
git -C $root archive --format=tar "--output=$output/source.tar" $commit
if ($LASTEXITCODE) { throw 'Source snapshot failed' }
docker --context desktop-linux volume create $targetVolume | Out-Null
if ($LASTEXITCODE) { throw 'Target volume creation failed' }
try {
    docker --context desktop-linux volume create $dependencyVolume | Out-Null
    if ($LASTEXITCODE) { throw 'Dependency volume creation failed' }
    docker --context desktop-linux run --rm -v "${targetVolume}:/profile" -v "${dependencyVolume}:/deps" -v "${output}:/out" --entrypoint sh ksip-dev:0.2.2 -c 'set -eu; mkdir -p /profile/src; tar -xf /out/source.tar -C /profile/src; cd /profile/src; export CARGO_HOME=/deps/cargo CARGO_TARGET_DIR=/profile/target FORGE_STORE=/deps/store CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=1; forge build --locked --release --target x86_64-unknown-linux-musl -p ksip --bin ksip; cp /profile/target/x86_64-unknown-linux-musl/release/ksip /out/ksip-symbols; sha256sum /out/ksip-symbols > /out/ksip-symbols.sha256'
    if ($LASTEXITCODE) { throw 'Forge build failed' }
    Set-Content -LiteralPath "$output/source-commit.txt" -Value $commit
} finally {
    docker --context desktop-linux volume rm $targetVolume | Out-Null
    Write-Host "Dependency volume retained for offline use: $dependencyVolume"
}
