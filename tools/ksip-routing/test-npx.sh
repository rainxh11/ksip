#!/bin/sh
set -eu
export npm_config_offline=true
mkdir /smoke
cd /smoke
generate() { npx --yes --package=/out/ksip-routing-0.1.0.tgz ksip-routing "$@"; }
reject() { if generate "$@"; then echo "Unexpected CLI success" >&2; exit 1; fi; }
generate --version
generate --list
for sdk in csharp rust go dart typescript; do
    generate --sdk "$sdk" "$sdk"
    test -s "$sdk/Dockerfile"
    test -s "$sdk/README.md"
    test -s "$sdk/wit/router.wit"
    test -f "$sdk/.dockerignore"
    test ! -e "$sdk/stage.sh"
done
generate --sdk ts
test -s ksip-routing-typescript/example/policy.ts
generate --sdk cs --out go/nested
test -s go/nested/Policy/Policy.cs
generate --sdk golang alias
test -s alias/go.mod
echo sentinel > go/README.md
reject --sdk rust go
grep -qx sentinel go/README.md
reject --sdk java
reject --sdk go ../escape
reject --sdk rust /absolute
reject --sdk ts --sdk dart
ln -s /tmp linked
reject --sdk dart linked/escape
test ! -e /tmp/escape
mkdir /installed
cd /installed
npm install --no-audit --no-fund /out/*.tgz
npx --offline ksip-routing --sdk csharp
test -s ksip-routing-csharp/Policy/Policy.cs
