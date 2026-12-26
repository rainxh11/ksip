"""Extended push-journal capacity against real KSIP in isolated Docker.

Usage: python3 -Bu lab/parking/journal_capacity_wire.py KSIP_BINARY COMPONENT
"""
import functools
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

import push_outcome_wire as push
import reload_wire as shared

gate = shared.gate
LIMIT = 8192


def clear_gateway():
    with gate.Gateway.lock:
        gate.Gateway.requests.clear()
        gate.Gateway.error = None


def old_wake_after_extended_history():
    call_id = "earliest-" + secrets.token_hex(8) + "@parking.invalid"
    reservation = "wake:" + hashlib.sha256(call_id.encode()).hexdigest()

    def scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
        journal = root / "push.journal"
        before = journal.read_text().splitlines()
        # One earliest wake, 4096 later synthetic IDs and the seed registration.
        assert len(before) == len(set(before)) == 4098
        assert before[0] == reservation and before[-1].startswith("reg-")
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        address = (gate.HOST, udp)
        pbx.sendto(invite.encode(), address)
        final, peer = push.receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
        pbx.sendto(invite.encode(), address)
        replay, source = push.receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
        assert replay == final and source == peer
        pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
        time.sleep(.5)
        assert not gate.events(call_id=call_id), "old wake reached gateway"
        assert journal.read_text().splitlines() == before

        # A distinct call still gets a wake and cancellation at this history size.
        push.scenario("zero", announce=False)(root, key, process, logpath, udp, ws_port, pbx, clients)
        after = journal.read_text().splitlines()
        # The zero-recipient scenario also exercises a late phone registration.
        assert len(after) == len(set(after)) == 4101, len(after)
        assert after[-3].startswith("wake:") and after[-2] == "cancel:" + after[-3][5:]
        assert after[-1].startswith("reg-")
        assert after[:len(before)] == before and after.count(reservation) == 1
        assert not gate.events(call_id=call_id)
        assert process.poll() is None
        print("PASS earliest wake remains blocked after 4096 later IDs; fresh wake succeeds", flush=True)

    clear_gateway()
    shared.main(scenario, ("allow.wasm",), initial_records=4096,
                initial_ids=(reservation,), journal_max_ids=LIMIT)


def recovery_bounds(limit, count):
    def scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
        journal = root / "push.journal"
        assert any(f"records={count:,}" in line.split() and f"limit={limit:,}" in line.split()
                   for line in logpath.read_text().splitlines() if "Push journal" in line)
        peak = next(line.split()[1] for line in Path(f"/proc/{process.pid}/status").read_text().splitlines()
                    if line.startswith("VmHWM:"))
        process.terminate()
        assert process.wait(timeout=8) in (0, -15)
        digest = hashlib.sha256(journal.read_bytes()).digest()
        audit = Path(__file__).resolve().parents[2] / "scripts" / "push_journal_audit.py"
        checked = subprocess.run([sys.executable, "-B", str(audit), "--max-ids", str(limit),
                                  str(journal)], capture_output=True, timeout=40)
        assert checked.returncode == (2 if limit - count - 1 < 2 else 0)
        assert json.loads(checked.stdout)["records"] == count + 1
        cfg = root / "server.toml"
        cfg.write_text(cfg.read_text().replace(f"journal_max_ids={limit}", "journal_max_ids=4096"))
        rejected = subprocess.run([sys.argv[1], "--config", str(cfg)], capture_output=True, timeout=10,
                                  env={**os.environ, "KSIP_TEST_BASIC":gate.BASIC,
                                       "KSIP_TEST_PUSH":gate.PUSH_SECRET, "NO_COLOR":"1"})
        assert rejected.returncode == 1
        assert b"invalid mobile publication settings" in rejected.stdout + rejected.stderr
        assert hashlib.sha256(journal.read_bytes()).digest() == digest
        print(f"PASS recovered {count} IDs, audited seed, refused downgrade without changes, "
              f"server peak {peak} KiB", flush=True)

    clear_gateway()
    shared.main(scenario, ("allow.wasm",), initial_records=count, journal_max_ids=limit)


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    try:
        for slots in (1, 2, 3):
            clear_gateway()
            shared.main(push.capacity_scenario(slots, limit=LIMIT), ("allow.wasm",),
                        initial_records=LIMIT - 1 - slots, journal_max_ids=LIMIT)
        clear_gateway()
        shared.main(functools.partial(push.competing_wake, limit=LIMIT), ("allow.wasm",),
                    initial_records=LIMIT - 4, journal_max_ids=LIMIT)
        push.run_crash_recovery(initial_records=4096, journal_max_ids=LIMIT)
        old_wake_after_extended_history()
        recovery_bounds(LIMIT, 4096)
        if os.environ.get("KSIP_TEST_LARGE_JOURNAL") == "1":
            recovery_bounds(1048576, 1048574)
    finally:
        gate.Gateway.call_reply = None


if __name__ == "__main__":
    main()
