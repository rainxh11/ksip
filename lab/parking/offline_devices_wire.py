"""Offline device selection over real UDP/WS in Docker --network none.

Usage: offline_devices_wire.py KSIP_BINARY typed-fork-allow.wasm [CASE]
Each case starts a fresh process with synthetic credentials and endpoints.
"""
import hashlib
import secrets
import sys
import time

import late_fork_wire as fork
import reload_wire as shared

base = shared.base
gate = shared.gate


def register_b(ws, pbx, seq, wake=None):
    # Reuse the standard upstream challenge checks while preserving B's
    # distinct contact and synthetic push token on its tokenless wake.
    original = gate.mobile_register

    def request(sequence, **kwargs):
        text = original(sequence, **kwargs)
        return text.replace("m-alice@browser.invalid", fork.CONTACT_B).replace(
            gate.PUSH_TOKEN, gate.PUSH_TOKEN + "-" + fork.DEVICE_B
        )

    gate.mobile_register = request
    try:
        gate.register(ws, pbx, seq, wake=wake, device=fork.DEVICE_B)
    finally:
        gate.mobile_register = original


def close(ws, clients):
    ws.close()
    clients.remove(ws)
    time.sleep(.5)


def scenario(mode):
    def run(root, key, process, logpath, udp, ws_port, pbx, clients):
        # shared.main seeded A; register it again so both live flows can be
        # disconnected in the opposite order to their confirmed registrations.
        a = fork.new_ws(ws_port, clients)
        gate.register(a, pbx, 2, full=True)
        b = fork.new_ws(ws_port, clients)
        fork.register_other(b, pbx, 3)
        if mode == "refresh-a":
            gate.register(a, pbx, 4)  # tokenless refresh makes A newest
            close(a, clients)
            close(b, clients)
        else:
            close(b, clients)
            close(a, clients)

        call_id = mode + "-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        target = (gate.HOST, udp)
        pbx.sendto(invite.encode(), target)
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
        gate.wait_event("invite", call_id)
        assert len(gate.events("invite", call_id)) == 1, "expected one push"

        ws = fork.new_ws(ws_port, clients)
        marker = hashlib.sha256(call_id.encode()).hexdigest()
        if mode == "wake-b":
            register_b(ws, pbx, 5, wake=marker)
        else:
            gate.register(ws, pbx, 5, wake=marker)

        if mode == "stale-a":
            gate.ws_expect_no_invite(ws)
        else:
            branch = fork.branch_on(ws, call_id)
            contact = fork.CONTACT_B if mode == "wake-b" else "m-alice@browser.invalid"
            assert branch.startswith(f"INVITE sip:{contact};transport=ws SIP/2.0\r\n"), "wrong device contact"
            ws.send(base.pbx_reply(branch, 180).decode().replace(";tag=pbx", ";tag=device"))
            gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
            gate.ws_expect_no_invite(ws)

        pbx.sendto(gate.pbx_cancel(invite).encode(), target)
        gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
        if mode != "stale-a":
            cancel = ws.recv()
            assert cancel.startswith("CANCEL ") and base.fields(cancel, "Call-ID") == [call_id]
            assert base.fields(cancel, "Via")[0] == base.fields(branch, "Via")[0]
            ws.send(base.pbx_reply(cancel, 200).decode())
            ws.send(base.pbx_reply(branch, 487).decode().replace(";tag=pbx", ";tag=device"))
            ack = ws.recv()
            assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
        final, peer = gate.recv_pbx(pbx, gate.status_for(487, "INVITE", call_id))
        pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
        gate.wait_event("cancel", call_id)
        gate.ws_expect_no_invite(ws)
        assert len(gate.events("invite", call_id)) == 1
        assert len(gate.events("cancel", call_id)) == 1
        assert process.poll() is None
        print("PASS offline devices " + mode, flush=True)
    return run


if __name__ == "__main__":
    modes = ("wake-b", "stale-a", "refresh-a")
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] not in modes):
        raise SystemExit("usage: offline_devices_wire.py KSIP_BINARY typed-fork-allow.wasm [wake-b|stale-a|refresh-a]")
    selected = (sys.argv.pop(),) if len(sys.argv) == 4 else modes
    for mode in selected:
        with gate.Gateway.lock:
            gate.Gateway.requests.clear()
            gate.Gateway.error = None
        shared.main(scenario(mode), ("typed-fork-allow.wasm",))
