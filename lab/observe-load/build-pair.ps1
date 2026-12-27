# Run at the repo root. Only committed sources from the current HEAD are used.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$revision = git rev-parse HEAD
$folder = ".cache/homer/paired-$revision"
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$path = (Resolve-Path $folder).Path
git archive --format=tar "--output=$path/source.tar" HEAD Cargo.toml Cargo.lock rust-toolchain.toml Dockerfile crates wit config scripts/install_forge_linux.sh
docker run --rm --network none -v "${path}:/work" ksip-dev:0.2.2 sh -ec 'cd /work && mkdir source && tar xf source.tar -C source'
foreach ($name in 'candidate','control') {
    if ($name -eq 'control') {
        # Same metrics listener, no runtime-enabled capture or tracing branches.
        docker run --rm --network none -v "${path}:/work" ksip-dev:0.2.2 sh -ec '
            cd /work/source/crates/observe/src
            for file in service.rs trace.rs; do
                test "$(grep -c "^pub fn enabled() -> bool {" "$file")" = 1
                sed -i "/^pub fn enabled() -> bool {/,/^}/c\\#[inline(always)] pub fn enabled() -> bool { false }" "$file"
                grep -Fq "pub fn enabled() -> bool { false }" "$file"
            done'
    }
    $image = "ksip:observe-$name-$($revision.Substring(0,12))"
    docker build --build-arg KSIP_FEATURES=browser-edge -t $image "$path/source"
    $container = docker create $image
    try { docker cp "${container}:/usr/local/bin/ksip" "$path/$name" }
    finally { docker rm $container }
    Get-FileHash -Algorithm SHA256 "$path/$name" | Format-List
    docker image rm $image
}
Write-Output $path
