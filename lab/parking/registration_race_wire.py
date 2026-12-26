"""DEF-06 process gate for the instrumented, test-only offline decision barrier.

Run only via the isolated Docker fixture with a cfg(test) server adapter.
"""
import hashlib
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time

import reload_wire as shared

base = shared.base
gate = shared.gate


def scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
    hold = root / "hold-offline"

    def start(label):
        call_id = label + "-" + secrets.token_hex(6) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        hold.touch(exist_ok=False)
        started = time.monotonic()
        pbx.sendto(invite.encode(), (gate.HOST, udp))
        gate.recv_pbx(pbx, gate.status_for(100, "INVITE", call_id))
        return call_id, invite, started

    def release(started):
        elapsed = time.monotonic() - started
        hold.unlink()
        assert elapsed < 2, f"offline hold exceeded admission deadline: {elapsed:.3f}s"

    def reconnect(seq, wake=None):
        ws = base.Ws(ws_port)
        clients.append(ws)
        gate.register(ws, pbx, seq, wake=wake)
        return ws

    def no_effects(call_id):
        assert not gate.events(None, call_id), "unexpected call-event push or cancellation"

    def expect_ringing(call_id):
        def match(message):
            if base.fields(message, "Call-ID") != [call_id]:
                return False
            if base.fields(message, "CSeq") != ["1 INVITE"]:
                return False
            if message.startswith("SIP/2.0 180 "):
                return True
            if message.startswith("SIP/2.0 "):
                code = int(message.split(" ", 2)[1])
                assert code < 200, f"unexpected INVITE final {code} before ringing"
            return False
        gate.recv_pbx(pbx, match)

    # Cancel the pending native transaction before registration commits.
    cancelled_id, cancelled, started = start("cancel-held")
    pbx.sendto(gate.pbx_cancel(cancelled).encode(), (gate.HOST, udp))
    gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", cancelled_id))
    final, peer = gate.recv_pbx(pbx, gate.status_for(487, "INVITE", cancelled_id))
    pbx.sendto(gate.pbx_non2xx_ack(cancelled, final).encode(), peer)
    ws = reconnect(2)
    release(started)
    gate.ws_expect_no_invite(ws)
    no_effects(cancelled_id)
    ws.close(); clients.remove(ws)
    time.sleep(.5)
    print("PASS cancellation during offline admission prevents delivery and push", flush=True)

    # Even a live binding for the same authenticated handset is insufficient
    # when this REGISTER was sent to answer an unrelated push.
    other_id, other, started = start("foreign-marker")
    ws = reconnect(3, wake=secrets.token_hex(32))
    release(started)
    final, peer = gate.recv_pbx(pbx, gate.status_for(403, "INVITE", other_id))
    pbx.sendto(gate.pbx_non2xx_ack(other, final).encode(), peer)
    gate.ws_expect_no_invite(ws)
    no_effects(other_id)
    ws.close(); clients.remove(ws)
    time.sleep(.5)
    print("PASS unrelated wake cannot satisfy a pending offline lookup", flush=True)

    # Keep a valid result queued past the native two-second deadline.
    # A live registration cannot turn the timed-out transaction into a branch.
    expired_id, expired, started = start("expired-admission")
    ws = reconnect(4)
    unavailable = gate.status_for(503, "INVITE", expired_id)
    final, peer = gate.recv_pbx(pbx, unavailable, timeout=4)
    elapsed = time.monotonic() - started
    assert 1.95 <= elapsed < 4, f"unexpected offline timeout: {elapsed:.3f}s"
    ack = gate.pbx_non2xx_ack(expired, final).encode()
    pbx.sendto(ack, peer)
    hold.unlink()
    gate.ws_expect_no_invite(ws)
    pbx.sendto(expired.encode(), (gate.HOST, udp))
    repeated, source = gate.recv_pbx(pbx, unavailable)
    assert repeated == final and source == peer
    pbx.sendto(ack, source)
    no_effects(expired_id)
    ws.close(); clients.remove(ws)
    time.sleep(.5)
    print(f"PASS expired offline admission replays 503 at {elapsed:.3f}s", flush=True)

    # Registration commits after offline lookup and before the held decision.
    call_id, invite, started = start("registration-race")
    ws = reconnect(5)
    # The sole owner must still complete an unrelated call end to end
    # while the original offline decision is unavailable.
    base.call(ws, pbx, label="independent WS call completes during offline admission")
    assert hold.exists()
    no_effects(call_id)
    release(started)
    expect_ringing(call_id)
    branch = ws.recv()
    assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [call_id]
    # Retransmission must not create a second WS branch or wake.
    pbx.sendto(invite.encode(), (gate.HOST, udp))
    gate.ws_expect_no_invite(ws)
    rr = base.fields(branch, "Record-Route")
    assert len(rr) == 1
    accepted_ws = base.pbx_reply(branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {rr[0]}\r\n").decode()
    ws.send(accepted_ws)
    accepted, _ = gate.recv_pbx(pbx, gate.status_for(200, "INVITE", call_id))
    pbx.sendto(gate.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), (gate.HOST, udp))
    assert ws.recv().startswith("ACK ")
    ws.send(gate.ws_bye(branch, accepted_ws))
    bye, peer = gate.recv_pbx(pbx, lambda m: m.startswith("BYE ") and base.fields(m, "Call-ID") == [call_id])
    pbx.sendto(base.pbx_reply(bye, 200), peer)
    assert ws.recv().startswith("SIP/2.0 200 ")
    gate.ws_expect_no_invite(ws)
    no_effects(call_id)
    no_effects(cancelled_id)
    no_effects(other_id)
    no_effects(expired_id)
    assert process.poll() is None
    print("PASS committed same-device registration routes held INVITE without push", flush=True)
    print("PASS 5 instrumented offline-admission scenarios", flush=True)


def resume_races(root, key, process, logpath, udp, ws_port, pbx, clients):
    hold = root / "hold-offline"
    address = (gate.HOST, udp)

    def wake(call_id, seq):
        ws = base.Ws(ws_port)
        clients.append(ws)
        gate.register(ws, pbx, seq, wake=hashlib.sha256(call_id.encode()).hexdigest())
        return ws

    def close(ws):
        ws.close()
        clients.remove(ws)
        time.sleep(.4)

    for seq, action in enumerate(("cancel", "expire", "replace"), 2):
        call_id = action + "-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        pbx.sendto(invite.encode(), address)
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
        gate.wait_event("invite", call_id)
        # The owner enqueues resume before returning WS registration success.
        # Block completion consumption only after the push is committed.
        hold.touch(exist_ok=False)
        started = time.monotonic()
        ws = wake(call_id, seq)
        if action == "cancel":
            pbx.sendto(gate.pbx_cancel(invite).encode(), address)
            gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
            status = 487
        elif action == "expire":
            status = 503
        else:
            close(ws)
            ws = wake(call_id, seq + 1)
            hold.unlink()
            branch = ws.recv()
            assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [call_id]
            assert time.monotonic() - started < 2, "original resume expired before replacement"
            ws.send(base.pbx_reply(branch, 488).decode())
            ack = ws.recv()
            assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
            status = 488
        result = gate.status_for(status, "INVITE", call_id)
        final, peer = gate.recv_pbx(pbx, result, timeout=4)
        ack = gate.pbx_non2xx_ack(invite, final).encode()
        pbx.sendto(ack, peer)
        if action == "expire":
            assert 1.95 <= time.monotonic() - started < 4
        elif action == "cancel":
            assert time.monotonic() - started < 2
        if action != "replace":
            hold.unlink()
        gate.wait_event("cancel", call_id)
        pbx.sendto(invite.encode(), address)
        replay, source = gate.recv_pbx(pbx, result)
        assert replay == final and source == peer
        pbx.sendto(ack, source)
        gate.ws_expect_no_invite(ws)
        assert len(gate.events("invite", call_id)) == len(gate.events("cancel", call_id)) == 1
        assert process.poll() is None
        close(ws)
        print(f"PASS held resume {action} returned {status} with one wake and cancellation", flush=True)


def held_live_pair(action):
    """Pause only after both Wasm grants, before either live INVITE commits."""
    import late_fork_wire as fork

    def run(root, key, process, logpath, udp, ws_port, pbx, clients):
        a = fork.new_ws(ws_port, clients)
        gate.register(a, pbx, 2, full=True)
        b = fork.new_ws(ws_port, clients)
        fork.register_other(b, pbx, 3)
        live = [a, b]
        hold = root / "hold-late"
        hold.touch(exist_ok=False)
        address = (gate.HOST, udp)
        call_id = action + "-" + secrets.token_hex(6) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        began = time.monotonic()
        pbx.sendto(invite.encode(), address)
        gate.recv_pbx(pbx, gate.status_for(100, "INVITE", call_id))
        while not (root / "live-approved").exists():
            assert process.poll() is None and time.monotonic() - began < 1.8
            time.sleep(.01)
        status = 480
        if action == "cancel":
            pbx.sendto(gate.pbx_cancel(invite).encode(), address)
            gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
            status = 487
        elif action == "refresh":
            fork.register_other(b, pbx, 4, refresh=True)
        elif action == "disconnect":
            b.close()
            clients.remove(b)
            live.remove(b)
            time.sleep(.25)
        elif action == "third":
            c = fork.new_ws(ws_port, clients)
            fork.register_other(c, pbx, 4, device="device-three", contact="m-alice@third.invalid")
            live.append(c)
        elif action == "expire":
            status = 503
        else:
            raise AssertionError("unknown live race")
        if action != "expire":
            assert time.monotonic() - began < 2
            hold.unlink()
        result = gate.status_for(status, "INVITE", call_id)
        final, peer = gate.recv_pbx(pbx, result)
        if action == "expire":
            assert 1.9 <= time.monotonic() - began < 3.5
            hold.unlink()
        ack = gate.pbx_non2xx_ack(invite, final).encode()
        pbx.sendto(ack, peer)
        pbx.sendto(invite.encode(), address)
        replay, source = gate.recv_pbx(pbx, result)
        assert replay == final and source == peer
        pbx.sendto(ack, source)
        for phone in live:
            gate.ws_expect_no_invite(phone)
        assert not gate.events() and process.poll() is None
        print(f"PASS live approval {action} final {status} without push or INVITE", flush=True)

    return run


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ksip-race-") as tmp:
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
        shared.main(scenario, ("allow.wasm",))
        if "KSIP_RACE_WAKE_COMPONENT" in os.environ:
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            sys.argv[2] = os.environ["KSIP_RACE_WAKE_COMPONENT"]
            shared.main(resume_races, ("wake.wasm",))
        if "KSIP_RACE_FORK_COMPONENT" in os.environ:
            import late_fork_wire
            sys.argv[2] = os.environ["KSIP_RACE_FORK_COMPONENT"]
            for action in ("first-pending", "held-success", "held-cancel", "held-expiry", "held-disconnect"):
                with gate.Gateway.lock:
                    gate.Gateway.requests.clear()
                    gate.Gateway.error = None
                shared.main(late_fork_wire.scenario(action), ("fork.wasm",))
        if "KSIP_RACE_LIVE_COMPONENT" in os.environ:
            sys.argv[2] = os.environ["KSIP_RACE_LIVE_COMPONENT"]
            for action in ("cancel", "refresh", "disconnect", "third", "expire"):
                with gate.Gateway.lock:
                    gate.Gateway.requests.clear()
                    gate.Gateway.error = None
                shared.main(held_live_pair(action), ("live.wasm",))
