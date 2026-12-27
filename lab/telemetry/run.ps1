# Run from any working directory. Only the disposable Compose project is removed.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$generated = Join-Path $root '.cache/homer/generations'
$compose = Join-Path $PSScriptRoot 'compose.yml'
$oldPassword = $env:KSIP_GRAFANA_PASSWORD
if (docker ps -aq --filter 'label=com.docker.compose.project=ksip-telemetry') {
    throw 'An existing ksip-telemetry lab owns this project'
}
New-Item -ItemType Directory -Force $generated | Out-Null
docker run --rm --network none -v "${root}:/workspace:ro" -v ksip-registry:/cache/cargo -v "${generated}:/out" -w /workspace -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/tmp/target -e KSIP_PARKING_GENERATION_OUTPUT=/out ksip-rust-sdk:0.1.0 sh lab/parking/build-generations.sh
docker run --rm -v "${root}:/workspace:ro" -v ksip-cache:/cache ksip-dev:0.2.2 sh -ec 'forge build --locked -p ksip --features browser-edge,dns-pin --bin ksip; python3 -B lab/telemetry/check.py'
docker run --rm --network none -v "${root}:/workspace:ro" -v ksip-cache:/cache:ro -v "${generated}:/generations:ro" ksip-dev:0.2.2 sh -ec 'python3 -B lab/telemetry/transports.py /cache/forge-target/debug/ksip; python3 -B lab/telemetry/failure.py; python3 -B lab/telemetry/effects.py'
try {
    $env:KSIP_GRAFANA_PASSWORD = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    docker compose -f $compose config -q
    docker compose -f $compose up -d
    docker compose -f $compose run --rm -T probe
} finally {
    try {
        docker compose -f $compose --profile test down -v
    } finally {
        $env:KSIP_GRAFANA_PASSWORD = $oldPassword
    }
}
