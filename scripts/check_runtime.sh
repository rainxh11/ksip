#!/bin/sh
# Run inside the packaged image with no network or writable filesystem.
set -eu
test "$(id -u)" = 10001
test "$(id -g)" = 10001
test -s /etc/alpine-release
test -x /usr/local/bin/ksip
for tool in cargo forge rustc; do
  if command -v "$tool" >/dev/null; then
    echo "unexpected build tool in runtime" >&2
    exit 1
  fi
done

reject() {
  expected=$1
  shift
  if message=$(timeout 4 ksip "$@" 2>&1); then
    echo "invalid arguments unexpectedly accepted" >&2
    exit 1
  fi
  printf '%s\n' "$message" | grep -Fq -- "$expected"
}

case "$1" in
  default)
    reject 'requires the browser-edge build feature' --ws-config /missing
    reject 'requires one --dns-pin' --dns-pin 172.29.93.53:5353 node.lab.invalid
    ;;
  browser-edge)
    reject 'missing --ws-config path' --ws-config
    reject 'usage: ksip --ws-config PATH' --ws-config /missing extra
    reject 'requires one --dns-pin' --dns-pin 172.29.93.53:5353 node.lab.invalid
    ;;
  dns-pin)
    reject 'requires the browser-edge build feature' --ws-config /missing
    reject 'missing DNS target' --dns-pin 172.29.93.53:5353
    reject 'DNS requires a configured proxy' --dns-pin 172.29.93.53:5353 node.lab.invalid
    ;;
  *) exit 2 ;;
esac
echo "PASS $1 non-root Alpine runtime and CLI checks"
