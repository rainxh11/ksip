#!/bin/sh
set -eu

version=v0.2.2
case "$(uname -m)" in
    x86_64) arch=x86_64; digest=a92491827e2e86e78f88b8476c1823f5c2b3e44f337a26683eaa8546c506c358 ;;
    aarch64) arch=aarch64; digest=d4bcb4dd3e5fb607d8f4ccf82b799630deabd2ee76f569a010cc8d18b99ac402 ;;
    *) echo 'Forge is unavailable for this Linux host architecture' >&2; exit 1 ;;
esac

archive="forge-$version-$arch-unknown-linux-gnu.tar.gz"
download=$(mktemp)
trap 'rm -f "$download"' EXIT
curl --fail --silent --show-error --location --retry 3 \
    "https://github.com/0xtlt/forge/releases/download/$version/$archive" --output "$download"
printf '%s  %s\n' "$digest" "$download" | sha256sum -c -
mkdir -p "$FORGE_HOME"
tar -xzf "$download" -C "$FORGE_HOME"
forge --forge-version
forge doctor
