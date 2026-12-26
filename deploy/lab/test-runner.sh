#!/bin/sh
set -eu
if [ "$#" -ne 2 ] || [ "$1" != "--suite" ] || [ "$2" != "basic" ]; then
  echo 'Usage: test-runner --suite basic' >&2
  exit 2
fi
case "${LAB_TARGET:-a}:${PROXY_CONFIG:-proxy.toml}" in
  a:proxy.toml|b:proxy-b.toml) ;;
  *) echo 'LAB_TARGET and PROXY_CONFIG must select the matching a or b fixture' >&2; exit 2 ;;
esac
out=/output/ksip-basic
mkdir -p "$out"
# Acquire a single run per capture pair before the probe can open files.
mkdir "$out/.started" || { echo 'Output already used' >&2; exit 1; }
# probe.py removes old logs and result files. Refuse to run if any exist.
for file in "$out"/*.log "$out"/results.json "$out"/junit.xml "$out"/upstream-summary.json; do
  if [ -e "$file" ]; then echo "Output already exists: $file" >&2; exit 1; fi
done
ln -s "$out" /artifacts
status=0
timeout 180s python3 /lab/probe.py || status=$?
if [ "$status" -ne 0 ]; then
  echo "Probe failed or exceeded deadline (exit $status); inspect $out" >&2
  exit "$status"
fi
python3 -I - <<'PY'
import json
from pathlib import Path
p = Path('/artifacts')
required = {'captures-ready', 'ksip-health', 'sipp-answer', 'sipp-reject',
            'sipp-cancel', 'rtp-echo', 'upstream-signaling'}
try:
    rows = json.loads((p / 'results.json').read_text())
    assert len(rows) == len(required) and {r['name'] for r in rows} == required
    assert all(r['error'] is None for r in rows)
    assert all((p / name).is_file() and (p / name).stat().st_size > 0
               for name in ('junit.xml', 'upstream-summary.json', 'a.pcap', 'b.pcap'))
except (OSError, ValueError, KeyError, TypeError, AssertionError) as error:
    raise SystemExit(f'Missing or failed mandatory basic results: {error}')
print('All mandatory basic results are present and passing.')
PY
exit 0
