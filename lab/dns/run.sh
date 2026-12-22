#!/bin/sh
set -eu
mkdir -p artifacts/dns
rm -f artifacts/dns/upstream.pcap artifacts/dns/uas.log
compose="docker compose -p ksip-dns-lab -f lab/dns/compose.yml"
cleanup() {
  $compose logs --no-color > artifacts/dns/containers.log 2>&1 || true
  $compose down --volumes --remove-orphans || true
}
trap cleanup EXIT INT TERM
$compose build dns dns-bad upstream capture probe
$compose up -d dns dns-bad upstream capture
$compose up -d ksip
$compose run --rm --no-deps probe
upstream_id=$($compose ps -aq upstream)
test "$(timeout 10s docker wait "$upstream_id")" = 0
$compose stop ksip
$compose logs --no-color ksip > artifacts/dns/ksip.log
grep -q 'DNS upstream verified' artifacts/dns/ksip.log
$compose run --rm --no-deps probe capture
if $compose run --rm --no-deps ksip --config /lab/server.toml --dns-pin 172.29.93.54:5353 node.lab.invalid > artifacts/dns/rejected.log 2>&1; then
  echo 'bad DNS selection unexpectedly started' >&2
  exit 1
fi
grep -q 'DNS upstream verification failed' artifacts/dns/rejected.log
echo 'PASS valid pin, TTL expiry, established dialog and mismatched startup'
