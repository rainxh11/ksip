#!/bin/sh
set -eu
project=ksip-cdr-lab
compose="docker compose -p $project -f lab/cdr/compose.yml"
if docker volume inspect "${project}_cdr-data" >/dev/null 2>&1; then
    echo "Dedicated lab volume already exists; inspect it before removal" >&2
    exit 1
fi
trap '$compose down -v' EXIT INT TERM
$compose up -d init upstream ksip
$compose run --rm --no-deps probe
$compose logs --no-color ksip | grep -F 'CDR accounting capacity exhausted; new calls disabled'
upstream=$($compose ps -q upstream)
test "$(docker inspect -f '{{.State.Running}}' "$upstream")" = true
echo 'PASS upstream remained running and capacity health was logged'
