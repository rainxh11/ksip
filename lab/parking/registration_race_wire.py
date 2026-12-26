"""DEF-06 process gate for the instrumented, test-only offline decision barrier.

Run only via the isolated Docker fixture with a cfg(test) server adapter.
"""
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
