#!/bin/sh
set -eu
root=$1
out=$2
mkdir -p "$out/wit" "$out/sip" "$out/cmd/policy"
cp "$root/wit/router.wit" "$out/wit/router.wit"
cp "$root/sdks/go/go.mod" "$root/sdks/go/go.sum" "$out/"
cp "$root/sdks/go/sip/sip.go" "$out/sip/sip.go"
cp "$root/sdks/go/cmd/example/allocator.go" "$out/cmd/policy/allocator.go"
