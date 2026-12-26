#!/bin/sh
set -eu
cd /opt/ksip
./node_modules/.bin/tsc --noEmit -p /src/tsconfig.json
mkdir -p /out
./node_modules/.bin/esbuild /src/example/policy.ts --bundle --format=iife --platform=neutral --target=es2020 --outfile=/out/policy.js
