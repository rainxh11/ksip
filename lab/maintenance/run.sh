#!/bin/sh
set -eu
project=ksip-maintenance-lab
compose="docker compose -p $project -f lab/maintenance/compose.yml"
if docker volume inspect "${project}_bin" >/dev/null 2>&1; then
    echo "Dedicated lab volume already exists; inspect it before removal" >&2
    exit 1
fi
trap '$compose down -v' EXIT INT TERM
wait_log() {
    container=$1
    wanted=$2
    tries=0
    until docker logs "$container" 2>&1 | grep -Fq "$wanted"; do
        tries=$((tries + 1))
        test "$tries" -lt 150
        test "$(docker inspect -f '{{.State.Running}}' "$container")" = true
        sleep .1
    done
}
wait_exit() {
    container=$1
    tries=0
    while test "$(docker inspect -f '{{.State.Running}}' "$container")" = true; do
        tries=$((tries + 1))
        test "$tries" -lt 1000
        sleep .1
    done
}
$compose up -d init ksip
server=$($compose ps -q ksip)
wait_log "$server" 'UDP listener started'
docker kill --signal TERM "$server" >/dev/null
wait_exit "$server"
test "$(docker inspect -f '{{.State.ExitCode}}' "$server")" = 0
docker logs "$server" 2>&1 | grep -F 'Maintenance drain completed'
echo 'PASS idle SIGTERM exits cleanly'
$compose up -d --force-recreate ksip upstream
server=$($compose ps -q ksip)
wait_log "$server" 'UDP listener started'
$compose up -d probe
probe=$($compose ps -q probe)
wait_log "$probe" 'CALL READY'
docker kill --signal TERM "$server" >/dev/null
wait_log "$server" 'Maintenance draining; readiness unavailable'
$compose run --rm --no-deps intruder
wait_exit "$probe"
test "$(docker inspect -f '{{.State.ExitCode}}' "$probe")" = 0
docker logs "$probe"
wait_exit "$server"
test "$(docker inspect -f '{{.State.ExitCode}}' "$server")" != 0
docker logs "$server" 2>&1 | grep -F 'Maintenance drain timed out; remaining work uncertain'
upstream=$($compose ps -q upstream)
test "$(docker inspect -f '{{.State.Running}}' "$upstream")" = true
echo 'PASS timeout reported with nonzero exit and no extra upstream call'
export MAINTENANCE_CONFIG=./server-long.toml
$compose up -d --force-recreate ksip upstream
server=$($compose ps -q ksip)
wait_log "$server" 'UDP listener started'
$compose up -d --force-recreate probe
probe=$($compose ps -q probe)
wait_log "$probe" 'CALL READY'
docker kill --signal TERM "$server" >/dev/null
wait_exit "$probe"
test "$(docker inspect -f '{{.State.ExitCode}}' "$probe")" = 0
docker logs "$probe"
wait_exit "$server"
test "$(docker inspect -f '{{.State.ExitCode}}' "$server")" = 0
docker logs "$server" 2>&1 | grep -F 'Maintenance drain completed'
echo 'PASS active call drained after native transaction retention and exited cleanly'
