"""Extended push-journal capacity against real KSIP in isolated Docker.

Usage: python3 -Bu lab/parking/journal_capacity_wire.py KSIP_BINARY COMPONENT
"""
import functools
import hashlib
import secrets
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
        assert len(after) == len(set(after)) == 4100
        assert after[:len(before)] == before and after.count(reservation) == 1
        assert not gate.events(call_id=call_id)
        assert process.poll() is None
        print("PASS earliest wake remains blocked after 4096 later IDs; fresh wake succeeds", flush=True)

    clear_gateway()
    shared.main(scenario, ("allow.wasm",), initial_records=4096,
                initial_ids=(reservation,), journal_max_ids=LIMIT)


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
    finally:
        gate.Gateway.call_reply = None


if __name__ == "__main__":
    main()
