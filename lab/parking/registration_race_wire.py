"""DEF-06 process gate for the instrumented, test-only offline decision barrier.

Run only via the isolated Docker fixture with a cfg(test) server adapter.
"""
import secrets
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

    def reconnect(seq):
        ws = base.Ws(ws_port)
        clients.append(ws)
        # Same synthetic device, with no X-Saylo-Push-Wake marker.
        gate.register(ws, pbx, seq)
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

    # Registration commits after offline lookup and before the held decision.
    call_id, invite, started = start("registration-race")
    ws = reconnect(3)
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
    assert process.poll() is None
    print("PASS committed same-device registration routes held INVITE without push", flush=True)
    print("PASS 2 instrumented offline-admission scenarios", flush=True)


if __name__ == "__main__":
    shared.main(scenario, ("allow.wasm",))
