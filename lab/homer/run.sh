#!/bin/sh
# Disposable Linux Docker control and proxy check; no captures or passwords saved.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
case "$(uname -s)" in
    MSYS*|MINGW*) root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd -W); export MSYS_NO_PATHCONV=1 ;;
esac
project="ksip-homer-run-$$"
file="$root/lab/homer/compose.yml"
mode=${1:-}
case "$mode" in ""|--ui) ;; *) echo "Usage: run.sh [--ui]" >&2; exit 2;; esac
compose() {
    if [ "$mode" = --ui ]; then set -- -f "$root/lab/homer/ui.yml" "$@"; fi
    docker compose -p "$project" -f "$file" --profile ksip --profile test "$@"
}
image=ghcr.io/sipcapture/homer:11.0.394@sha256:012c98eb84cd96f44e7c95f924a8e60c469fcf6f32552652c3c0a4cb5bd49871
volume="${project}_homer-data"
if [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ] || docker volume inspect "$volume" >/dev/null 2>&1; then
    echo 'Project or volume already exists; refusing reuse.' >&2
    exit 1
fi
cleanup() {
    status=$?
    trap - EXIT INT TERM
    compose down --volumes --remove-orphans >/dev/null 2>&1 || true
    # The bootstrap volume is created before Compose labels it.
    if [ -z "$(docker ps -aq --filter "volume=$volume")" ]; then
        docker volume rm "$volume" >/dev/null 2>&1 || true
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker image inspect ksip:homer-lab ksip-p1-sip-asterisk:20.22.0 "$image" >/dev/null
[ -f "$root/artifacts/proxy.wasm" ] || { echo 'Missing proxy.wasm fixture' >&2; exit 1; }
compose config -q
docker volume create "$volume" >/dev/null
docker run --rm --network bridge -v "$volume:/data/homer" --entrypoint /homer "$image" system --install-extensions >/dev/null
compose build sipp >/dev/null
compose up -d homer asterisk ksip >/dev/null
container=$(compose ps -q homer)
asterisk=$(compose ps -q asterisk)
password=''
for n in $(seq 1 60); do
    password=$(docker logs "$container" 2>&1 | sed -n 's/.*bootstrap_password="\{0,1\}\([^ " ]*\).*/\1/p' | head -n 1)
    if [ -n "$password" ] && docker exec "$asterisk" asterisk -rx 'module show like res_hep_pjsip' 2>/dev/null | grep -q 'Running'; then break; fi
    sleep 1
done
[ -n "$password" ] || { echo 'Bootstrap password missing' >&2; exit 1; }
ready=false
for n in $(seq 1 60); do
    if docker exec "$container" /homer search --host 127.0.0.1:8080 --user admin --pass "$password" --limit 1 >/dev/null 2>&1; then ready=true; break; fi
    sleep 1
done
[ "$ready" = true ] || { echo 'HOMER did not become searchable' >&2; exit 1; }
if denial=$(docker exec -e HOME=/tmp/invalid-auth "$container" /homer search --host 127.0.0.1:8080 --user admin --pass wrong-password --limit 1 2>&1); then
    echo 'Invalid HOMER login unexpectedly succeeded' >&2; exit 1
fi
printf '%s' "$denial" | grep -q 'login failed (HTTP 401)' || { echo 'Invalid login did not return HTTP 401' >&2; exit 1; }
echo 'PASS invalid HOMER credentials denied'
call() {
    compose run --rm --no-deps sipp 172.29.198.10:5060 -sf /lab/call.xml -i 172.29.198.20 -p 5061 -m 1 -timeout 15s -timeout_error -nostdin -cid_str "$1-%u@lab.invalid" >/dev/null
}
search_check() {
    cid="$1-1@lab.invalid"
    for n in $(seq 1 30); do
        if docker exec "$container" /homer search --host 127.0.0.1:8080 --call-id "$cid" --event-type "${3:-call}" --format json 2>/dev/null |
            compose run --rm -T --no-deps --entrypoint python3 sipp /lab/assert_search.py "$cid" "$2" 2>/dev/null; then return 0; fi
        sleep 1
    done
    echo "Search assertions failed for $cid" >&2
    return 1
}
call combined
search_check combined both
if [ "$mode" = --ui ]; then
    compose up -d --no-deps ui >/dev/null
    echo "Open http://127.0.0.1:18080 and sign in as admin."
    echo "In another local terminal, inspect docker logs $container for bootstrap_password."
    echo "Search the recent call combined-1@lab.invalid and open Call Flow."
    echo "Press Enter to remove the disposable lab and its data."
    read -r _ || true
    exit 0
fi
docker exec "$asterisk" asterisk -rx 'module unload res_hep_pjsip.so' >/dev/null
call ksiponly
search_check ksiponly ksip
echo 'PASS two SIPp calls and HOMER combined/KSIP-only searches'
compose run --rm -T --no-deps --entrypoint python3 sipp /lab/privacy.py
search_check privacy privacy default
docker exec "$container" /homer search --host 127.0.0.1:8080 --call-id privacy-1@lab.invalid --event-type default --format pcap -o /tmp/privacy.pcap >/dev/null
docker exec "$container" base64 /tmp/privacy.pcap |
    compose run --rm -T --no-deps --entrypoint python3 sipp /lab/assert_pcap.py privacy-1@lab.invalid
if compose logs --no-color ksip homer 2>&1 | grep -q PRIVATEPROBE; then
    echo 'Privacy sentinel found in service logs' >&2
    exit 1
fi
echo 'PASS privacy sentinel absent from KSIP and HOMER logs'
