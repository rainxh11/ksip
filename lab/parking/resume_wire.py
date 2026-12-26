"""Isolated parked-call authorization across signed generation changes."""
import hashlib
import os
import secrets
import signal
import time

import reload_wire as shared

base = shared.base
gate = shared.gate
response = shared.response
sign = shared.sign
wait_log = shared.wait_log


def scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
    def park(label):
        call_id = label + "-" + secrets.token_hex(6) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        pbx.sendto(invite.encode(), (gate.HOST, udp))
        gate.recv_pbx(pbx, response(180, call_id))
        gate.wait_event("invite", call_id)
        return call_id, invite

    def activate(expected, generation, component):
        sign(root, key, expected, generation, component)
        os.kill(process.pid, signal.SIGHUP)
        wait_log(logpath, "Routing generation activated", generation, process)

    def wake(call_id, sequence):
        ws = base.Ws(ws_port); clients.append(ws)
        gate.register(ws, pbx, sequence, wake=hashlib.sha256(call_id.encode()).hexdigest())
        return ws

    def finish_allowed(ws, call_id):
        branch = ws.recv()
        assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [call_id]
        rr = base.fields(branch, "Record-Route"); assert len(rr) == 1
        accepted_ws = base.pbx_reply(branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {rr[0]}\r\n").decode()
        ws.send(accepted_ws)
        accepted, _ = gate.recv_pbx(pbx, response(200, call_id))
        pbx.sendto(gate.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), (gate.HOST, udp))
        assert ws.recv().startswith("ACK ")
        ws.send(gate.ws_bye(branch, accepted_ws))
        bye, peer = gate.recv_pbx(pbx, lambda m: m.startswith("BYE ") and base.fields(m, "Call-ID") == [call_id])
        pbx.sendto(base.pbx_reply(bye, 200), peer)
        assert ws.recv().startswith("SIP/2.0 200 ")
        gate.wait_event("cancel", call_id)
        assert len(gate.events("invite", call_id)) == 1
        assert len(gate.events("cancel", call_id)) == 1

    def close(ws):
        ws.close(); clients.remove(ws); time.sleep(.5)

    # A newer inbound-denying policy must not replace the original allow.
    allowed_id, _ = park("pinned-allow")
    activate(1, 2, "deny-inbound.wasm")
    ws = wake(allowed_id, 2)
    finish_allowed(ws, allowed_id)
    close(ws)
    print("PASS pinned allow resumes while active generation denies inbound", flush=True)

    # Hold two different generations on the same mobile AoR, then install
    # an allowing policy while both are pending. Stay within the host's
    # four-generation bound including the retained initial dialog.
    denied = park("pinned-deny")
    activate(2, 3, "trap-inbound.wasm")
    trapped = park("pinned-trap")
    activate(3, 4, "allow.wasm")
    for (call_id, invite), policy, seq in ((denied, "deny", 3), (trapped, "trap", 4)):
        ws = wake(call_id, seq)
        final, peer = gate.recv_pbx(pbx, gate.status_for(503, "INVITE", call_id))
        # ACK before waiting on the WebSocket. Otherwise an autonomous UDP
        # retry could falsely satisfy the duplicate-INVITE assertion below.
        ack = gate.pbx_non2xx_ack(invite, final).encode()
        pbx.sendto(ack, peer)
        gate.ws_expect_no_invite(ws)
        gate.wait_event("cancel", call_id)
        # Retransmission must reuse the final outcome, without replaying push.
        pbx.sendto(invite.encode(), (gate.HOST, udp))
        replay, source = gate.recv_pbx(pbx, gate.status_for(503, "INVITE", call_id))
        assert source == peer and replay == final, "different INVITE final on retransmission"
        pbx.sendto(ack, peer)
        gate.ws_expect_no_invite(ws)
        assert len(gate.events("invite", call_id)) == 1
        assert len(gate.events("cancel", call_id)) == 1
        gate.register(ws, pbx, seq + 10)
        close(ws)
        assert process.poll() is None
        print("PASS pinned " + policy + " fails closed after active generation allows", flush=True)

    # A subsequent complete call proves the session and server still work.
    recovery_id, _ = park("recovery")
    ws = wake(recovery_id, 5)
    finish_allowed(ws, recovery_id)
    assert process.poll() is None
    print("PASS clean call after denial and trap", flush=True)
    print("PASS 4 isolated pinned resume scenarios", flush=True)


if __name__ == "__main__":
    shared.main(scenario, ("allow.wasm", "deny-inbound.wasm", "trap-inbound.wasm"))
