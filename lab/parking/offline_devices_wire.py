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
        restricted = mode in ("noninvite-b", "no-invite")
        fork.register_other(b, pbx, 3, preferences=';methods="OPTIONS,MESSAGE"' if restricted else "")
        if mode == "no-invite":
            close(a, clients)
        elif mode == "refresh-a":
            gate.register(a, pbx, 4)  # tokenless refresh makes A newest
            close(a, clients)
            close(b, clients)
        elif mode != "noninvite-b":
            close(b, clients)
            if mode != "live-a":
                close(a, clients)

        call_id = mode + "-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        target = (gate.HOST, udp)
        pbx.sendto(invite.encode(), target)
        if mode == "no-invite":
            # Every live binding excludes INVITE. A refresh must not turn
            # a retransmission of the rejected transaction into a new call.
            final, peer = gate.recv_pbx(pbx, gate.status_for(480, "INVITE", call_id))
            pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
            gate.ws_expect_no_invite(b)
            fork.register_other(b, pbx, 4, refresh=True, preferences=';methods="INVITE,BYE"')
            pbx.sendto(invite.encode(), target)
            replay, source = gate.recv_pbx(pbx, gate.status_for(480, "INVITE", call_id))
            assert replay == final and source == peer
            pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
            gate.ws_expect_no_invite(b)
            assert not gate.events()
            call_id = "eligible-" + secrets.token_hex(8) + "@parking.invalid"
            invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
            pbx.sendto(invite.encode(), target)
        if mode in ("live-a", "noninvite-b", "no-invite"):
            live = b if mode == "no-invite" else a
            branch = fork.branch_on(live, call_id)
            contact = fork.CONTACT_B if mode == "no-invite" else "m-alice@browser.invalid"
            # The standard inbound path canonicalizes the permanent PBX alias.
            assert branch.startswith("INVITE sip:m-alice@local.sip SIP/2.0\r\n")
            assert base.fields(branch, "To") == ["<sip:m-alice@local.sip>"]
            accepted = fork.answer(live, branch, "device-a", contact)
            response, _ = gate.recv_pbx(pbx, gate.status_for(200, "INVITE", call_id))
            assert base.fields(response, "To") == [base.fields(invite, "To")[0] + ";tag=device-a"], base.fields(response, "To")
            pbx.sendto(gate.pbx_in_dialog("ACK", response, 1, pbx).encode(), target)
            ack = live.recv()
            assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
            fork.bye_dialog(live, branch, accepted, pbx, call_id)
            gate.ws_expect_no_invite(live)
            assert not gate.events("invite", call_id) and not gate.events("cancel", call_id)
            assert process.poll() is None
            if mode == "noninvite-b":
                gate.ws_expect_no_invite(b)
            print("PASS live device " + mode, flush=True)
            return
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
        gate.wait_event("invite", call_id)
        assert len(gate.events("invite", call_id)) == 1, "expected one push"

        ws = fork.new_ws(ws_port, clients)
        marker = hashlib.sha256(call_id.encode()).hexdigest()
        stale = None
        decline = mode in ("decline-b", "method-decline")
        delivers = not decline and mode != "stale-a"
        if mode == "stale-decline":
            stale = ws
            fork.register_other(stale, pbx, 5, device=gate.DEVICE, contact="m-alice@browser.invalid",
                                refresh=True, wake=marker, decline=True)
            gate.ws_expect_no_invite(stale)
            assert not gate.events("cancel", call_id)
            ws = fork.new_ws(ws_port, clients)
        if mode == "method-refresh":
            # A correlated wake with no INVITE support cannot consume the wait.
            fork.register_other(ws, pbx, 5, refresh=True, wake=marker, preferences=';methods="MESSAGE,OPTIONS"')
            gate.ws_expect_no_invite(ws)
            assert not gate.events("cancel", call_id)
            assert len(gate.events("invite", call_id)) == 1
        if mode in ("wake-b", "stale-decline", "decline-b", "method-refresh", "method-decline"):
            preferences = {"method-refresh": ';methods="INVITE,BYE"', "method-decline": ";methods=OPTIONS"}
            fork.register_other(ws, pbx, 6, refresh=True, wake=marker, decline=decline,
                                preferences=preferences.get(mode, ""))
        else:
            gate.register(ws, pbx, 5, wake=marker)

        if delivers:
            branch = fork.branch_on(ws, call_id)
            contact = "m-alice@browser.invalid" if mode == "refresh-a" else fork.CONTACT_B
            assert branch.startswith(f"INVITE sip:{contact};transport=ws SIP/2.0\r\n"), "wrong device contact"
            ws.send(base.pbx_reply(branch, 180).decode().replace(";tag=pbx", ";tag=device"))
            gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
        gate.ws_expect_no_invite(ws)

        if not decline:
            pbx.sendto(gate.pbx_cancel(invite).encode(), target)
            gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
        if delivers:
            cancel = ws.recv()
            assert cancel.startswith("CANCEL ") and base.fields(cancel, "Call-ID") == [call_id]
            assert base.fields(cancel, "Via")[0] == base.fields(branch, "Via")[0]
            ws.send(base.pbx_reply(cancel, 200).decode())
            ws.send(base.pbx_reply(branch, 487).decode().replace(";tag=pbx", ";tag=device"))
            ack = ws.recv()
            assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
        status = 486 if decline else 487
        final, peer = gate.recv_pbx(pbx, gate.status_for(status, "INVITE", call_id))
        pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
        gate.wait_event("cancel", call_id)
        gate.ws_expect_no_invite(ws)
        if stale:
            gate.ws_expect_no_invite(stale)
        assert len(gate.events("invite", call_id)) == 1
        assert len(gate.events("cancel", call_id)) == 1
        assert process.poll() is None
        print("PASS offline devices " + mode, flush=True)
    return run


if __name__ == "__main__":
    modes = ("live-a", "noninvite-b", "wake-b", "stale-a", "refresh-a", "stale-decline",
             "decline-b", "method-refresh", "method-decline", "no-invite")
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] not in modes):
        raise SystemExit("usage: offline_devices_wire.py KSIP_BINARY typed-fork-allow.wasm [" + "|".join(modes) + "]")
    selected = (sys.argv.pop(),) if len(sys.argv) == 4 else modes
    for mode in selected:
        with gate.Gateway.lock:
            gate.Gateway.requests.clear()
            gate.Gateway.error = None
        shared.main(scenario(mode), ("typed-fork-allow.wasm",))
