set -eu
# Every invocation runs a fresh scenario with a finite deadline.
timeout 20 sipp ksip:5060 -sf /lab/options.xml -m 3 -r 10 -timeout 10s -timeout_error -nostdin
timeout 20 sipp ksip:5060 -sf /lab/max-forwards.xml -m 3 -r 10 -timeout 10s -timeout_error -nostdin
python3 /lab/probe.py
