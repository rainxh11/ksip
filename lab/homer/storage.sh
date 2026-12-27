#!/bin/sh
# Synthetic disposable data only. Never mount an existing lake.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
case "$(uname -s)" in MSYS*|MINGW*) root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd -W); export MSYS_NO_PATHCONV=1;; esac
project="ksip-homer-storage-$$"
file="$root/lab/homer/compose.yml"
vol="${project}_homer-data"
copy="${project}_copy"
old=ghcr.io/sipcapture/homer@sha256:7bd4b2c71e1caebd6c50683bcbdc54e45c69bb0736fade7d31aa1d84a0d32ba2
new=ghcr.io/sipcapture/homer:11.0.394@sha256:012c98eb84cd96f44e7c95f924a8e60c469fcf6f32552652c3c0a4cb5bd49871
compose() { docker compose -p "$project" -f "$file" -f "$root/lab/homer/upgrade.yml" --profile ksip --profile test "$@"; }
if docker container inspect "$project-replay" >/dev/null 2>&1; then echo 'Rehearsal name in use' >&2; exit 1; fi
if [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ] || docker volume inspect "$vol" >/dev/null 2>&1 || docker volume inspect "$copy" >/dev/null 2>&1; then echo 'Project collision' >&2; exit 1; fi
cleanup() {
    status=$?; trap - EXIT INT TERM
    docker rm -f "$project-replay" >/dev/null 2>&1 || true
    compose down --volumes --remove-orphans >/dev/null 2>&1 || true
    for v in "$vol" "$copy"; do
        if [ -z "$(docker ps -aq --filter "volume=$v")" ]; then docker volume rm "$v" >/dev/null 2>&1 || true; fi
    done
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker image inspect "$old" "$new" ksip-homer-sipp:3.7.3 ksip-p1-sip-asterisk:20.22.0 ksip:homer-lab >/dev/null
[ -f "$root/artifacts/proxy.wasm" ]
compose config -q
docker volume create "$vol" >/dev/null
# The release installer downloads extensions; neither downloads nor data are committed.
docker run --rm --network bridge -v "$vol:/data/homer" --entrypoint /homer "$old" system --install-extensions >/dev/null
compose up -d homer asterisk ksip >/dev/null
container=$(compose ps -q homer)
password=''
for n in $(seq 1 60); do
    password=$(docker logs "$container" 2>&1 | sed -n 's/.*bootstrap_password="\{0,1\}\([^ " ]*\).*/\1/p' | head -n 1)
    [ -z "$password" ] || break
    sleep 1
done
[ -n "$password" ] || { echo 'Missing bootstrap password' >&2; exit 1; }
ready() {
    for n in $(seq 1 60); do
        if docker exec "$1" /homer search --host 127.0.0.1:8080 --user admin --pass "$password" --limit 1 >/dev/null 2>&1; then return 0; fi
        if [ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null)" != true ]; then echo 'HOMER stopped during readiness' >&2; return 1; fi
        sleep 1
    done
    echo 'HOMER search readiness timed out' >&2; return 1
}
deny() {
    if denial=$(docker exec -e HOME=/tmp/invalid-auth-unique "$1" /homer search --host 127.0.0.1:8080 --user admin --pass wrong-password --limit 1 2>&1); then echo 'Invalid auth succeeded' >&2; return 1; fi
    printf '%s' "$denial" | grep -q 'login failed (HTTP 401)'
    echo 'PASS fresh-session invalid login HTTP 401'
}
search() {
    for n in $(seq 1 30); do
        if [ "$3" = 0 ]; then
            if result=$(docker exec "$1" /homer search --host 127.0.0.1:8080 --from 3d --event-type default --call-id "$2" --format json 2>&1) && printf '%s' "$result" | grep -q 'No results\.' && printf '%s' "$result" | grep -q '0 rows returned'; then
                echo "PASS search $2 rows=0"; return 0
            fi
        elif docker exec "$1" /homer search --host 127.0.0.1:8080 --from 3d --event-type default --call-id "$2" --format json 2>/dev/null | compose run --rm -T --no-deps --entrypoint python3 sipp /lab/storage_count.py "$2" "$3" 2>/dev/null; then return 0; fi
        sleep 1
    done
    echo "Search failed: $2 expected=$3" >&2; return 1
}
ready "$container"; deny "$container"
test "$(docker inspect --format '{{.Image}}' "$container")" = "$(docker image inspect --format '{{.Id}}' "$old")"
echo 'PASS synthetic lake initialized by 11.0.393'
compose run --rm -T --no-deps --entrypoint python3 sipp /lab/retention_seed.py
search "$container" retention-old@lab.invalid 1
search "$container" retention-recent@lab.invalid 1
compose stop homer >/dev/null
# Copy a stopped synthetic lake only; never copy another project's data.
docker volume create "$copy" >/dev/null
docker run --rm --network none -v "$vol:/source:ro" -v "$copy:/copy" --entrypoint sh ksip-homer-sipp:3.7.3 -ec '
    bytes=$(du -sb /source | cut -f1)
    test "$bytes" -le 268435456
    cp -a /source/. /copy/
    du -sb /source /copy
    test "$bytes" = "$(du -sb /copy | cut -f1)"'
net="${project}_lab"
replay_start() {
    docker run -d --name "$project-replay" --network "$net" --ip 172.29.198.2 -v "$copy:/data/homer" -v "$root/lab/homer/homer.json:/lab/homer.json:ro" "$1" /homer --config-path /lab/homer.json --syslog-disable >/dev/null
    ready "$project-replay"
}
replay_stop() { docker stop --time 20 "$project-replay" >/dev/null; docker rm "$project-replay" >/dev/null; }
replay_start "$old"; deny "$project-replay"
search "$project-replay" retention-old@lab.invalid 1
search "$project-replay" retention-recent@lab.invalid 1
replay_stop
replay_start "$new"; deny "$project-replay"
search "$project-replay" retention-recent@lab.invalid 1
compose run --rm -T --no-deps -e FIXTURE_PREFIX=upgrade --entrypoint python3 sipp /lab/retention_seed.py
search "$project-replay" upgrade-recent@lab.invalid 1
replay_stop
docker run --rm --network none -v "$copy:/data/homer" -v "$root/lab/homer/homer.json:/lab/homer.json:ro" --entrypoint /homer "$new" system --config-path /lab/homer.json --compaction-retention-days 1 >/dev/null
replay_start "$new"
search "$project-replay" retention-old@lab.invalid 0
search "$project-replay" retention-recent@lab.invalid 1
replay_stop
replay_start "$old"; deny "$project-replay"
search "$project-replay" upgrade-recent@lab.invalid 1
search "$project-replay" retention-old@lab.invalid 0
replay_stop
echo 'PASS synthetic offline-copy upgrade, retention and rollback checks'
compose start homer >/dev/null
ready "$container"
search "$container" retention-old@lab.invalid 1
search "$container" retention-recent@lab.invalid 1
search "$container" upgrade-recent@lab.invalid 0
compose stop homer >/dev/null
echo 'PASS original snapshot remains independently restorable'
# The data mount below is a new, container-local 256 MiB tmpfs, not a host
# filesystem or a named volume. The memory limit bounds total container usage.
docker run -d --name "$project-replay" --network "$net" --ip 172.29.198.2 --memory 768m --user 0 --tmpfs /data/homer:rw,exec,size=256m,uid=1000,gid=1000 -v "$copy:/seed:ro" -v "$root/lab/homer/homer.json:/lab/homer.json:ro" --entrypoint sh "$new" -ec 'cp -a /seed/. /data/homer/; chown -R 1000:1000 /data/homer; exec su -s /bin/sh homer -c "exec /homer --config-path /lab/homer.json --syslog-disable"' >/dev/null
ready "$project-replay"
docker exec --user 0 "$project-replay" df -Pk /data/homer
if docker exec --user 0 "$project-replay" sh -c 'dd if=/dev/zero of=/data/homer/pressure bs=1048576 count=256' >/dev/null 2>&1; then echo 'Expected bounded tmpfs to fill' >&2; exit 1; fi
docker exec --user 0 "$project-replay" df -Pk /data/homer
docker exec --user 0 "$project-replay" sh -c 'df -Pk /data/homer | awk "NR == 2 { if (\$4 != 0) exit 1 }"'
echo 'PASS isolated tmpfs reached its 256 MiB limit'
compose run --rm --no-deps sipp 172.29.198.10:5060 -sf /lab/call.xml -i 172.29.198.20 -p 5061 -m 1 -timeout 15s -timeout_error -nostdin -cid_str 'storage-pressure-%u@lab.invalid' >/dev/null
echo 'PASS one SIPp call through KSIP during tmpfs pressure'
docker exec --user 0 "$project-replay" rm /data/homer/pressure
docker exec --user 0 "$project-replay" df -Pk /data/homer
compose run --rm -T --no-deps -e FIXTURE_PREFIX=recovery --entrypoint python3 sipp /lab/retention_seed.py
search "$project-replay" recovery-recent@lab.invalid 1
echo 'PASS synthetic ingestion/search after releasing tmpfs pressure'
replay_stop
