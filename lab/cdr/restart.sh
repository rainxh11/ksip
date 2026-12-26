#!/bin/sh
set -eu
project=ksip-cdr-restart
compose="docker compose -p $project -f lab/cdr/compose.yml"
if docker volume inspect "${project}_cdr-data" >/dev/null 2>&1; then
    echo "Dedicated lab volume already exists; inspect it before removal" >&2
    exit 1
fi
trap '$compose down -v' EXIT INT TERM
$compose up -d init upstream ksip
id=$($compose ps -q ksip)
ready() {
    tries=0
    until docker logs "$id" 2>&1 | grep -Fq 'CDR accounting ready'; do
        tries=$((tries + 1))
        test "$tries" -lt 100
        sleep .1
    done
}
ready
$compose stop ksip
docker logs "$id" 2>&1 | grep -F 'CDR run closed cleanly'
$compose start ksip
sleep 1
test "$(docker inspect -f '{{.State.Running}}' "$id")" = true
$compose run --rm --no-deps --entrypoint python3 probe ../lab/wire.py crash
docker kill --signal KILL "$id" >/dev/null
$compose start ksip
tries=0
while test "$(docker inspect -f '{{.State.Running}}' "$id")" = true; do
    tries=$((tries + 1))
    test "$tries" -lt 100
    sleep .1
done
docker logs "$id" 2>&1 | grep -F 'CDR reconciliation required: unclean run'
test "$(docker inspect -f '{{.State.ExitCode}}' "$id")" != 0
echo 'PASS clean restart and crash fence requiring offline reconciliation'
