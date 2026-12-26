#!/bin/sh
set -eu
rm -f /artifacts/client.pcap
tcpdump --immediate-mode -i any -U -s 0 -w /artifacts/client.pcap 'udp port 5061' > /artifacts/client-capture.log 2>&1 &
capture_pid=$!
stop_capture() { kill "$capture_pid" 2>/dev/null || :; wait "$capture_pid" 2>/dev/null || :; }
trap stop_capture EXIT INT TERM
ready=0
for unused in 1 2 3 4 5 6 7 8 9 10; do
    if [ -f /artifacts/client.pcap ] && [ "$(wc -c < /artifacts/client.pcap)" -ge 24 ]; then ready=1; break; fi
    kill -0 "$capture_pid" 2>/dev/null || break
    sleep 0.2
done
[ "$ready" -eq 1 ] || { echo 'client capture failed to start' >&2; exit 1; }
set +e
python3 /lab/probe.py
original_exit=$?
python3 /lab/observed_cancel.py
observed_exit=$?
set -e
[ "$original_exit" -eq 0 ] && [ "$observed_exit" -eq 0 ]
