#!/bin/sh
set -eu
case "${KSIP_BROWSER_PHASE:-basic}" in basic|denial|baseline|forward-enabled|features|access) ;; *) printf '%s\n' 'Unsupported browser test phase' >&2; exit 2 ;; esac
nss_db=/home/pwuser/.pki/nssdb
trap 'rm -rf "$nss_db"; rm -f /tmp/ksip-tone.wav' EXIT
mkdir -p "$nss_db" /artifacts
if [ "${KSIP_BROWSER_PHASE:-basic}" = access ]; then
  test -s /run/access-profile/profile.json
else
  test -r /run/browser-secrets/ca.crt
  for identity in alice bob carol; do test -s "/run/browser-secrets/$identity"; done
fi
certutil -N -d "sql:$nss_db" --empty-password
if [ -r /run/browser-secrets/ca.crt ]; then
  certutil -A -d "sql:$nss_db" -n "KSIP synthetic browser lab" -t 'C,,' -i /run/browser-secrets/ca.crt
fi
node /app/tests/tone.mjs
npm test
