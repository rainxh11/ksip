#!/bin/sh
# Real-process deferred call gates using previously built policy generations.
: "${KSIP_LAB_GENERATIONS:?set the absolute generation directory}"
case "$KSIP_LAB_GENERATIONS" in /*) ;; *) echo 'generation directory must be absolute' >&2; exit 2 ;; esac
[ -d "$KSIP_LAB_GENERATIONS" ] || { echo 'missing generation directory' >&2; exit 2; }
. deploy/lab/suites/process-common.sh
for name in allow deny deny-inbound trap-inbound typed-allow typed-deny typed-trap typed-oversize typed-schema typed-reject typed-registration-only typed-mismatch typed-fork-allow typed-fork-deny typed-fork-trap typed-live-allow typed-live-deny typed-live-trap; do
    [ -s "$KSIP_LAB_GENERATIONS/$name.wasm" ] || { echo "missing $name.wasm" >&2; exit 2; }
done
sha256sum "$KSIP_LAB_GENERATIONS"/*.wasm > "$output/generation-sha256.txt"
g=/generations
b=/bins/ksip
run_gate reload lab/parking/reload_wire.py "$b" "$g/allow.wasm" "$g/deny.wasm"
require_marker reload 'PASS 6 isolated access reload scenarios'
run_gate resume lab/parking/resume_wire.py "$b" "$g/allow.wasm" "$g/deny-inbound.wasm" "$g/trap-inbound.wasm"
require_marker resume 'PASS 4 isolated pinned resume scenarios'
run_gate late-fork lab/parking/late_fork_wire.py "$b" "$g/typed-allow.wasm" "$g/typed-fork-allow.wasm" "$g/typed-fork-deny.wasm" "$g/typed-fork-trap.wasm"
require_marker late-fork 'PASS late fork branch-limit'
run_gate late-live lab/parking/late_fork_wire.py "$b" "$g/typed-allow.wasm" "$g/typed-live-allow.wasm" "$g/typed-live-deny.wasm" "$g/typed-live-trap.wasm"
require_marker late-live 'PASS late fork branch-limit'
run_gate live-fork lab/parking/live_fork_wire.py "$b" "$g/typed-live-allow.wasm" "$g/typed-live-deny.wasm" "$g/typed-live-trap.wasm" "$g/typed-fork-allow.wasm"
require_marker live-fork 'PASS live fork method-limit'
run_gate offline-devices lab/parking/offline_devices_wire.py "$b" "$g/typed-fork-allow.wasm"
require_marker offline-devices 'PASS live device no-invite'
run_gate push-outcome lab/parking/push_outcome_wire.py "$b" "$g/typed-live-allow.wasm"
require_marker push-outcome 'PASS restart after lost reply suppresses replay and allows a fresh wake'
run_gate journal-capacity lab/parking/journal_capacity_wire.py "$b" "$g/typed-live-allow.wasm"
grep -Fq 'PASS recovered 4096 IDs, audited seed, refused downgrade without changes,' "$output/journal-capacity.log" || { echo 'Missing journal recovery success' >&2; exit 1; }
run_gate deferred-churn lab/parking/deferred_churn_wire.py "$b" "$g/typed-fork-allow.wasm"
grep -Fq 'distinct calls: single wake/cancel each and successful recovery dialog' "$output/deferred-churn.log" || { echo 'Missing churn recovery success' >&2; exit 1; }
run_gate typed lab/parking/typed_wire.py "$b" "$g/typed-allow.wasm" "$g/typed-deny.wasm" "$g/typed-trap.wasm" "$g/typed-oversize.wasm" "$g/typed-schema.wasm" "$g/typed-reject.wasm" "$g/allow.wasm" "$g/typed-registration-only.wasm" "$g/typed-mismatch.wasm"
require_marker typed 'PASS signed guest with an incompatible resume result rejected'
