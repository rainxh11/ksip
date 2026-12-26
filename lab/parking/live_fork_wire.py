"""Live registered-device fork gate; run only in Docker --network none.

Usage: live_fork_wire.py KSIP_BINARY typed-live-allow.wasm typed-live-deny.wasm
       typed-live-trap.wasm typed-fork-allow.wasm
"""
import os
import secrets
import signal
import socket
import sys
import time

import late_fork_wire as fork
import offline_devices_wire as offline
import reload_wire as shared

base = offline.base
gate = offline.gate
CONTACT_A = "m-alice@browser.invalid"
CONTACT_C = "m-alice@browser-c.invalid"


def no_parking_response(pbx, call_id):
    """Allow native 100 Trying, but never a parking-generated 180 or final."""
    end = time.monotonic() + .4
    while time.monotonic() < end:
        pbx.settimeout(max(.01, end - time.monotonic()))
        try:
            packet, _ = pbx.recvfrom(65535)
        except socket.timeout:
            break
        message = packet.decode()
        assert base.fields(message, "Call-ID") == [call_id], message
        assert gate.status_for(100, "INVITE", call_id)(message), message
    pbx.settimeout(5)


def receive_denial(pbx, call_id):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        pbx.settimeout(max(.05, deadline - time.monotonic()))
        raw, peer = pbx.recvfrom(65535)
        message = raw.decode()
        if gate.status_for(403, "INVITE", call_id)(message):
            return message, peer
        assert gate.status_for(100, "INVITE", call_id)(message), message
    raise AssertionError("missing denial")


def cancel_branch(ws, branch, call_id, tag):
    cancel = ws.recv()
    assert cancel.startswith("CANCEL ") and base.fields(cancel, "Call-ID") == [call_id]
    assert base.fields(cancel, "Via")[0] == base.fields(branch, "Via")[0]
    ws.send(base.pbx_reply(cancel, 200).decode())
    ws.send(base.pbx_reply(branch, 487).decode().replace(";tag=pbx", ";tag=" + tag))
    ack = ws.recv()
    assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]


def scenario(mode):
    def run(root, key, process, logpath, udp, ws_port, pbx, clients):
        # The shared harness seeds an offline binding; establish two fresh live flows.
        a = fork.new_ws(ws_port, clients)
        gate.register(a, pbx, 2, full=True)
        b = fork.new_ws(ws_port, clients)
        preferences = {"q-limit": ";q=0.2", "method-limit": ';methods="OPTIONS,MESSAGE"'}
        fork.register_other(b, pbx, 3, preferences=preferences.get(mode, ""))
        phones = [(a, CONTACT_A, "device-a"), (b, fork.CONTACT_B, "device-b")]
        excluded = None
        if mode in ("branch-limit", "q-limit", "method-limit"):
            c = fork.new_ws(ws_port, clients)
            fork.register_other(c, pbx, 4, device="synthetic-device-3", contact=CONTACT_C,
                                preferences=';q=0.7;methods="INVITE,BYE"' if mode == "q-limit" else "")
            # URI tie-break picks B and C. Lower q or no INVITE excludes B.
            excluded = a if mode == "branch-limit" else b
            phones = [phones[1 if excluded is a else 0], (c, CONTACT_C, "device-c")]
        if mode == "downgrade":
            shared.sign(root, key, 1, 2, "typed-fork-allow.wasm")
            os.kill(process.pid, signal.SIGHUP)
            shared.wait_log(logpath, "Routing generation rejected", 1, process)

        call_id = mode + "-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        target = (gate.HOST, udp)
        pbx.sendto(invite.encode(), target)
        if mode in ("deny", "trap"):
            final, peer = receive_denial(pbx, call_id)
            ack = gate.pbx_non2xx_ack(invite, final).encode()
            pbx.sendto(invite.encode(), target)
            replay, source = receive_denial(pbx, call_id)
            assert replay == final and source == peer, "final response was not replayed exactly"
            pbx.sendto(ack, peer)
            for ws, _, _ in phones:
                gate.ws_expect_no_invite(ws)
        else:
            branches = []
            for ws, contact, tag in phones:
                branch = fork.branch_on(ws, call_id)
                assert branch.startswith(f"INVITE sip:{contact};transport=ws SIP/2.0\r\n"), branch
                assert base.fields(branch, "To") == [f"<sip:m-alice@park.invalid:{udp}>"]
                branches.append((ws, contact, tag, branch))
            assert base.fields(branches[0][3], "Via")[0] != base.fields(branches[1][3], "Via")[0]
            no_parking_response(pbx, call_id)
            if excluded is not None:
                gate.ws_expect_no_invite(excluded)
            for ws, _, tag, branch in branches:
                ws.send(base.pbx_reply(branch, 180).decode().replace(";tag=pbx", ";tag=" + tag))
                gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
            if mode == "cancel":
                pbx.sendto(gate.pbx_cancel(invite).encode(), target)
                gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
                for ws, _, tag, branch in branches:
                    cancel_branch(ws, branch, call_id, tag)
                final, peer = gate.recv_pbx(pbx, gate.status_for(487, "INVITE", call_id))
                pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
            else:
                winner, loser = (branches[1], branches[0]) if mode == "winner-b" else branches
                ws, contact, tag, branch = winner
                other, other_contact, other_tag, other_branch = loser
                ok = fork.answer(ws, branch, tag, contact)
                if mode == "crossed":
                    cancel = other.recv()
                    assert cancel.startswith("CANCEL ") and base.fields(cancel, "Call-ID") == [call_id]
                    assert base.fields(cancel, "Via")[0] == base.fields(other_branch, "Via")[0]
                    other.send(base.pbx_reply(cancel, 200).decode())
                    first, _ = gate.recv_pbx(pbx, gate.status_for(200, "INVITE", call_id))
                    late = fork.answer(other, other_branch, other_tag, other_contact)
                    second, _ = gate.recv_pbx(pbx, lambda msg: gate.status_for(200, "INVITE", call_id)(msg) and base.fields(msg, "To") == fork.pbx_to(late, udp))
                    fork.ack_dialog(ws, ok, pbx, udp, call_id, first)
                    fork.ack_dialog(other, late, pbx, udp, call_id, second)
                    fork.bye_dialog(ws, branch, ok, pbx, call_id)
                    fork.bye_dialog(other, other_branch, late, pbx, call_id)
                else:
                    cancel_branch(other, other_branch, call_id, other_tag)
                    fork.ack_and_bye(ws, branch, ok, pbx, udp, call_id)
            for ws, _, _ in phones:
                gate.ws_expect_no_invite(ws)
            if excluded is not None:
                gate.ws_expect_no_invite(excluded)
        time.sleep(.2)
        assert not gate.events(), "live call emitted a push event"
        assert process.poll() is None
        print("PASS live fork " + mode, flush=True)
    return run


def main():
    names = ("typed-live-allow.wasm", "typed-live-deny.wasm", "typed-live-trap.wasm", "typed-fork-allow.wasm")
    if len(sys.argv) != len(names) + 2:
        raise SystemExit("usage: live_fork_wire.py KSIP_BINARY " + " ".join(names))
    original = sys.argv
    executable = original[1]
    artifacts = dict(zip(names, original[2:]))
    try:
        for mode, initial in (("winner-a", names[0]), ("winner-b", names[0]),
                              ("crossed", names[0]), ("cancel", names[0]),
                              ("deny", names[1]), ("trap", names[2]),
                              ("downgrade", names[0]), ("branch-limit", names[0]),
                              ("q-limit", names[0]), ("method-limit", names[0])):
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            components = (initial, names[3]) if mode == "downgrade" else (initial,)
            sys.argv = [original[0], executable, *(artifacts[name] for name in components)]
            shared.main(scenario(mode), components)
    finally:
        sys.argv = original


if __name__ == "__main__":
    main()
