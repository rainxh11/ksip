#!/bin/sh
set -eu
cd "/gates/$1"
forge build --locked --offline -p ksip --bin ksip > /tmp/build.log 2>&1 || { tail -10 /tmp/build.log; exit 2; }
score=0
if timeout 25 python3 /gates/admission_wire.py /cache/forge-target/debug/ksip >/tmp/flood.log 2>&1; then score=$((score+1)); fi
if timeout 25 python3 /gates/admission_proxy_wire.py /cache/forge-target/debug/ksip /gates/proxy.wasm >/tmp/call.log 2>&1; then score=$((score+1)); fi
grep -hE 'wire responses=|proxy overload:|AssertionError|Error:|timed out|UDP admission counters' /tmp/flood.log /tmp/call.log | cut -c1-160 || true
echo "passes=$score"
