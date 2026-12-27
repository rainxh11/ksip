#!/bin/sh
# After run.ps1, replay only the HEP frames from the new live test into an empty lake.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
case "$(uname -s)" in MSYS*|MINGW*) root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd -W); export MSYS_NO_PATHCONV=1;; esac
project="ksip-correlation-$$"
export KSIP_TEST_LAKE="${project}_data"
image=ghcr.io/sipcapture/homer:11.0.394@sha256:012c98eb84cd96f44e7c95f924a8e60c469fcf6f32552652c3c0a4cb5bd49871
compose() { docker compose -p "$project" -f "$root/lab/telemetry/compose.yml" -f "$root/lab/telemetry/homer.yml" --profile test "$@"; }
if [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ] || docker volume inspect "$KSIP_TEST_LAKE" >/dev/null 2>&1; then exit 1; fi
KSIP_GRAFANA_PASSWORD=$(docker run --rm --network none ksip-dev:0.2.2 openssl rand -hex 24)
export KSIP_GRAFANA_PASSWORD
compose config -q
docker volume create "$KSIP_TEST_LAKE" >/dev/null
cleanup() {
    code=$?
    trap - EXIT INT TERM
    compose down -v >/dev/null 2>&1 || true
    docker volume rm "$KSIP_TEST_LAKE" >/dev/null 2>&1 || true
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker run --rm --network bridge -v "$KSIP_TEST_LAKE:/data/homer" --entrypoint /homer "$image" system --install-extensions >/dev/null
compose up -d homer collector tempo grafana prometheus >/dev/null
server=$(compose ps -q homer)
ready=false
for n in $(seq 1 60); do
    password=$(docker logs "$server" 2>&1 | sed -n 's/.*bootstrap_password="\{0,1\}\([^ " ]*\).*/\1/p' | head -n 1)
    if [ -n "$password" ] && docker exec "$server" /homer search --host 127.0.0.1:8080 --user admin --pass "$password" --limit 1 >/dev/null 2>&1; then ready=true; break; fi
    sleep 1
done
unset password
[ "$ready" = true ] || { echo "HOMER readiness failed" >&2; exit 1; }
case "${1:-}" in
  "") result=$(compose run --rm -T --no-deps probe) ;;
  --external|--continuation)
    export KSIP_TELEMETRY_NETWORK="${project}_lab"
    if [ "$1" = --continuation ]; then set -- -Continuation; else set --; fi
    result=$(pwsh -NoProfile -File "$root/lab/external-services/sip/run.ps1" -Observe "$@")
    result=$(printf '%s\n' "$result" | tr -d '\r')
    ;;
  *) echo "Expected --external, --continuation or no arguments" >&2; exit 2 ;;
esac
printf '%s\n' "$result" | grep '^PASS '
checks=$(printf '%s\n' "$result" | grep '^CHECK ')
while read -r _ kind cid count; do
    found=false
    for n in $(seq 1 25); do
        if docker exec "$server" /homer search --host 127.0.0.1:8080 --call-id "$cid" --event-type "$kind" --format json 2>/dev/null |
          docker run --rm --network none -i -v "$root/lab/homer:/lab:ro" ksip-dev:0.2.2 python3 -B /lab/storage_count.py "$cid" "$count" 1001 2>/dev/null; then found=true; break; fi
        sleep 1
    done
    [ "$found" = true ] || { echo "Missing $kind group of $count" >&2; exit 1; }
done <<EOF
$checks
EOF
echo 'PASS all independently observed groups searchable in HOMER'
