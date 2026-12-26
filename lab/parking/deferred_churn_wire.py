"""Bounded signed reload and deferred-call churn, in Docker --network none.

Usage: deferred_churn_wire.py KSIP_BINARY typed-fork-allow.wasm
Pass --drain before the test executable to require native owner accounting.
The release executable exposes no test counters. This profile has no media relay.
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import os
import secrets
import signal
import time

import reload_wire as shared

base = shared.base
gate = shared.gate


def require_drained(logpath, process):
    # Match the order in ParkHost::test_resource_counts. Verify positive
    # observations before accepting a zero sample so startup cannot pass.
    marker = "KSIP_TEST_PARK_COUNTS "
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        assert process.poll() is None, "test server exited before settlement"
        samples = [json.loads(line.split(marker, 1)[1])
                   for line in logpath.read_text(errors="replace").splitlines()
                   if marker in line]
        assert samples and all(len(sample) == 9 for sample in samples)
        if samples[-1] == [0] * 9:
            assert any(s[4] and s[6] and s[7] and s[8] for s in samples), "no active wait observed"
            assert any(s[4] and s[6] and not s[7] for s in samples), "no retained transaction observed"
            print("PASS deferred owner settled with all nine resource counts zero", flush=True)
            return
        time.sleep(.1)
    raise AssertionError(f"retained deferred resources: {samples[-1]}")


def scenario(root, key, process, logpath, udp, ws_port, pbx, clients, *, drain=False):
    target = (gate.HOST, udp)
    calls = []
    generation = 1

    def parked(label):
        call_id = label + "-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        pbx.sendto(invite.encode(), target)
        ringing, _ = gate.recv_pbx(pbx, shared.response(180, call_id))
        gate.wait_event("invite", call_id)
        pbx.sendto(invite.encode(), target)
        replay, _ = gate.recv_pbx(pbx, shared.response(180, call_id))
        assert replay == ringing, "retransmit changed the provisional response"
        assert len(gate.events("invite", call_id)) == 1
        calls.append(call_id)
        return call_id, invite

    def finish(call_id, invite, status, timeout=6):
        final, peer = gate.recv_pbx(pbx, shared.response(status, call_id), timeout=timeout)
        ack = gate.pbx_non2xx_ack(invite, final).encode()
        pbx.sendto(ack, peer)
        gate.wait_event("cancel", call_id)
        pbx.sendto(invite.encode(), target)
        replay, replay_peer = gate.recv_pbx(pbx, shared.response(status, call_id))
        assert replay == final and replay_peer == peer, "final response replay changed"
        pbx.sendto(ack, replay_peer)
        assert len(gate.events("invite", call_id)) == 1
        assert len(gate.events("cancel", call_id)) == 1

    def reload():
        nonlocal generation
        shared.sign(root, key, generation, generation + 1, "typed-fork-allow.wasm")
        os.kill(process.pid, signal.SIGHUP)
        generation += 1
        shared.wait_log(logpath, "Routing generation activated", generation, process)

    def retired(old):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            lines = logpath.read_text(errors="replace").splitlines()
            if any("Routing generation retired" in line and f"generation={old}" in line.split() for line in lines):
                return
            assert process.poll() is None, "server exited while waiting for retirement"
            time.sleep(.05)
        raise AssertionError(f"generation {old} did not retire")

    # Five sequential waits exceed the per-AoR live limit of four, while
    # staying below the fixture's separate 16-entry native retention capacity.
    # Drain each replaced generation before another batch to respect its cap.
    for batch in range(2):
        first_id, first_invite = parked(f"batch{batch}-0")
        old = generation
        reload()
        pbx.sendto(gate.pbx_cancel(first_invite).encode(), target)
        gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", first_id))
        finish(first_id, first_invite, 487)
        for index in range(1, 5):
            call_id, invite = parked(f"batch{batch}-{index}")
            pbx.sendto(gate.pbx_cancel(invite).encode(), target)
            gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
            finish(call_id, invite, 487)
        retired(old)
        print(f"PASS batch {batch + 1}: five calls, reload and generation {old} retirement", flush=True)

    started = time.monotonic()
    call_id, invite = parked("timeout")
    old = generation
    reload()
    finish(call_id, invite, 504, timeout=35)
    elapsed = time.monotonic() - started
    assert 29 <= elapsed < 37, f"unexpected native wait duration {elapsed:.2f}s"
    retired(old)
    print(f"PASS native timeout after {elapsed:.1f}s and generation {old} retirement", flush=True)

    call_id, invite = parked("recovery")
    ws = base.Ws(ws_port)
    clients.append(ws)
    gate.register(ws, pbx, 2, wake=hashlib.sha256(call_id.encode()).hexdigest())
    branch = ws.recv()
    assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [call_id]
    routes = base.fields(branch, "Record-Route")
    assert len(routes) == 1
    ws_ok = base.pbx_reply(branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {routes[0]}\r\n").decode()
    ws.send(ws_ok)
    accepted, _ = gate.recv_pbx(pbx, shared.response(200, call_id))
    pbx.sendto(gate.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), target)
    assert ws.recv().startswith("ACK ")
    ws.send(gate.ws_bye(branch, ws_ok))
    bye, peer = gate.recv_pbx(pbx, lambda msg: msg.startswith("BYE ") and base.fields(msg, "Call-ID") == [call_id])
    pbx.sendto(base.pbx_reply(bye, 200), peer)
    assert ws.recv().startswith("SIP/2.0 200 ")
    gate.wait_event("cancel", call_id)
    if drain:
        old = generation
        reload()
        retired(old)
        require_drained(logpath, process)
    time.sleep(.5)
    for call_id in calls:
        assert len(gate.events("invite", call_id)) == 1, "duplicate wake"
        assert len(gate.events("cancel", call_id)) == 1, "duplicate cancellation"
    assert process.poll() is None
    print(f"PASS {len(calls)} distinct calls: single wake/cancel each and successful recovery dialog", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--drain"]:
        del sys.argv[1]
        with tempfile.TemporaryDirectory(prefix="ksip-drain-") as tmp:
            adapter = Path(tmp) / "server"
            adapter.write_text("""#!/bin/sh
set -eu
test "$1" = --config
export KSIP_RACE_SERVER_CONFIG="$2"
exec "$KSIP_RACE_TEST_BINARY" --exact access_server::registration_admission_race --ignored --nocapture
""")
            adapter.chmod(0o700)
            os.environ["KSIP_RACE_TEST_BINARY"] = str(Path(sys.argv[1]).resolve())
            sys.argv[1] = str(adapter)
            shared.main(lambda *args: scenario(*args, drain=True), ("typed-fork-allow.wasm",))
    else:
        shared.main(scenario, ("typed-fork-allow.wasm",))
