#!/bin/sh
set -eu
phase=${1:-all}
case "$phase" in all|basic|denial|baseline|forward-enabled|features|routing) ;; *) echo 'usage: sh lab/browser/run.sh [all|basic|denial|baseline|forward-enabled|features|routing]' >&2; exit 2 ;; esac
cd "$(dirname "$0")/../.."
project=ksip-browser
compose() { docker compose -p "$project" -f lab/browser/compose.yml "$@"; }
mkdir -p artifacts/browser
KSIP_ARTIFACT_GID=$(stat -c '%g' artifacts/browser 2>/dev/null || printf '%s' 1000)
case "$KSIP_ARTIFACT_GID" in ''|*[!0-9]*) KSIP_ARTIFACT_GID=1000 ;; esac
chmod g+w artifacts/browser
export KSIP_ARTIFACT_GID
rm -f artifacts/browser/browser-*.json artifacts/browser/asterisk-events.log artifacts/browser/ksip-events.log
cleanup() {
  status=$?
  trap - EXIT INT TERM
  # Only explicit safe dialplan markers, never SIP headers or raw packet data.
  compose logs --no-color asterisk 2>/dev/null | grep -oE 'KSIP_LAB_2000_ANSWERED|KSIP_LAB_2001_BOB|KSIP_LAB_2001_FORWARD_CAROL|KSIP_LAB_FORBIDDEN_DESTINATION_REACHED' > artifacts/browser/asterisk-events.log || :
  compose logs --no-color ksip 2>/dev/null | grep -oE '(REGISTER|INVITE|ACK|BYE|CANCEL|REFER|NOTIFY) (denied|client-send|upstream-send|guest-approved|guest-refused)|(client-send|upstream-send) \| status=[1-6][0-9][0-9]' > artifacts/browser/ksip-events.log || :
  compose down --volumes --remove-orphans >/dev/null 2>&1 || :
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
compose down --volumes --remove-orphans >/dev/null 2>&1
compose up -d --build --wait asterisk
denied=$(docker run --rm --network "${project}_lab" --entrypoint curl ksip-browser-secrets -s -o /dev/null -w '%{http_code}' http://172.29.91.11:8088/ws)
permitted=$(docker run --rm --network "${project}_lab" --ip 172.29.91.10 --entrypoint curl ksip-browser-secrets -s -o /dev/null -w '%{http_code}' http://172.29.91.11:8088/ws)
[ "$denied" = 403 ]
[ "$permitted" = 426 ]
printf '%s\n' 'Asterisk WebSocket source ACL passed'
compose up -d --no-deps ksip
compose run --rm --no-deps readiness
compose build probe
if [ "$phase" = basic ] || [ "$phase" = all ]; then
  compose run --rm --no-deps -e KSIP_BROWSER_PHASE=basic probe
fi
if [ "$phase" = baseline ] || [ "$phase" = routing ] || [ "$phase" = all ]; then
  compose run --rm --no-deps -e KSIP_BROWSER_PHASE=baseline probe
  compose logs --no-color asterisk 2>/dev/null | grep -q 'KSIP_LAB_2000_ANSWERED'
  compose logs --no-color asterisk 2>/dev/null | grep -q 'KSIP_LAB_2001_BOB'
fi
if [ "$phase" = forward-enabled ] || [ "$phase" = routing ] || [ "$phase" = all ]; then
  compose exec -T asterisk asterisk -rx 'database put lab forward-2001 carol' | grep -q 'Updated database successfully'
  compose exec -T asterisk asterisk -rx 'database get lab forward-2001' | grep -q 'Value: carol'
  compose run --rm --no-deps -e KSIP_BROWSER_PHASE=forward-enabled probe
  compose logs --no-color asterisk 2>/dev/null | grep -q 'KSIP_LAB_2001_FORWARD_CAROL'
fi
if [ "$phase" = features ] || [ "$phase" = all ]; then
  compose run --rm --no-deps -e KSIP_BROWSER_PHASE=features probe
fi
if [ "$phase" = denial ] || [ "$phase" = all ]; then
before=$(compose logs --no-color ksip 2>/dev/null | grep -Fc 'INVITE upstream-send' || :)
denied_before=$(compose logs --no-color ksip 2>/dev/null | grep -Fc 'INVITE denied' || :)
refused_before=$(compose logs --no-color ksip 2>/dev/null | grep -Fc 'INVITE guest-refused' || :)
compose run --rm --no-deps -e KSIP_BROWSER_PHASE=denial probe
after=$(compose logs --no-color ksip 2>/dev/null | grep -Fc 'INVITE upstream-send' || :)
denied_after=$(compose logs --no-color ksip 2>/dev/null | grep -Fc 'INVITE denied' || :)
refused_after=$(compose logs --no-color ksip 2>/dev/null | grep -Fc 'INVITE guest-refused' || :)
[ "$before" = "$after" ]
[ "$denied_after" -gt "$denied_before" ]
[ "$refused_after" -gt "$refused_before" ]
if compose logs --no-color asterisk 2>/dev/null | grep -q 'KSIP_LAB_FORBIDDEN_DESTINATION_REACHED'; then
  echo 'forbidden destination reached Asterisk' >&2; exit 1
fi
printf '%s\n' 'WSS unauthorized INVITE denied with no upstream INVITE'
fi
