"""Real UDP/WS late-registration fork gate, only in Docker --network none.

Usage: late_fork_wire.py KSIP_BINARY typed-allow.wasm typed-fork-allow.wasm
       typed-fork-deny.wasm typed-fork-trap.wasm
Each case uses a fresh server and the authenticated synthetic PBX harness.
"""
import hashlib
import os
import re
import secrets
import signal
import sys
import time

import reload_wire as shared

gate = shared.gate
base = shared.base
DEVICE_B = "synthetic-device-2"
CONTACT_B = "m-alice@browser-b.invalid"


def register_other(ws, pbx, seq, *, device=DEVICE_B, contact=CONTACT_B,
                   refresh=False, wake=None, decline=False, preferences=""):
    # A tokenless refresh must never bootstrap an unknown device.
    request = gate.mobile_register(seq, full=not refresh, device=device, wake=wake).replace("m-alice@browser.invalid", contact)
    if preferences:
        request = request.replace(";expires=60\r\n", f"{preferences};expires=60\r\n")
        assert preferences in base.fields(request, "Contact")[0]
    if decline:
        assert wake
        request = request.replace("Content-Length: 0\r\n", "X-Saylo-Push-Decline: 1\r\nContent-Length: 0\r\n")
    request = request.replace(gate.PUSH_TOKEN, gate.PUSH_TOKEN + "-" + device)
    assert contact in base.fields(request, "Contact")[0]
    assert device in base.fields(request, "Contact")[0]
    ws.send(request)
    raw, peer = pbx.recvfrom(65535)
    first = raw.decode()
    assert first.startswith("REGISTER ") and gate.TOKEN not in first
    challenge = 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n'
    pbx.sendto(base.pbx_reply(first, 401, challenge), peer)
    raw, retry_peer = pbx.recvfrom(65535)
    retry = raw.decode()
    assert retry_peer == peer and retry.startswith("REGISTER ")
    for packet in (first, retry):
        assert "x-saylo-push-" not in packet.lower() and gate.PUSH_TOKEN not in packet
        for value in base.fields(packet, "Contact"):
            assert ";q=" not in value.lower() and ";methods=" not in value.lower()
    authorization = base.fields(retry, "Authorization")
    assert len(authorization) == 1 and authorization[0].startswith("Digest ")
    pairs = re.findall(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', authorization[0])
    values = {key.lower(): quoted or bare for key, quoted, bare in pairs}
    assert values["username"] == "m-alice.blue" and values["realm"] == "pbx.invalid"
    assert values["nonce"] == "synthetic-nonce" and values["qop"] == "auth"
    assert values["uri"] == retry.split(" ", 2)[1]
    digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
    ha1 = digest(f'{values["username"]}:pbx.invalid:{gate.PASSWORD}')
    ha2 = digest(f'REGISTER:{values["uri"]}')
    expected = digest(f'{ha1}:synthetic-nonce:{values["nc"]}:{values["cnonce"]}:auth:{ha2}')
    assert secrets.compare_digest(values["response"], expected), "invalid upstream digest response"
    contacts = base.fields(retry, "Contact")
    assert len(contacts) == 1 and gate.PUSH_TOKEN not in contacts[0]
    pbx.sendto(base.pbx_reply(retry, 200, f"Contact: {contacts[0]}\r\n"), peer)
    assert ws.recv().startswith("SIP/2.0 200 ")


def new_ws(port, clients):
    ws = base.Ws(port)
    clients.append(ws)
    return ws


def branch_on(ws, call_id):
    branch = ws.recv()
    assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [call_id], branch
    return branch


def answer(ws, branch, tag, contact):
    routes = base.fields(branch, "Record-Route")
    assert len(routes) == 1
    reply = base.pbx_reply(branch, 200, f"Contact: <sip:{contact};transport=ws>\r\nRecord-Route: {routes[0]}\r\n").decode()
    reply = reply.replace(";tag=pbx", ";tag=" + tag)
    ws.send(reply)
    return reply


def pbx_to(ws_ok, udp):
    (mobile_to,) = base.fields(ws_ok, "To")
    assert mobile_to.startswith(f"<sip:m-alice@park.invalid:{udp}>;tag=device-")
    return [mobile_to.replace("sip:m-alice@", "sip:m-alice.blue@", 1)]


def ack_dialog(ws, ws_ok, pbx, udp, call_id, accepted=None):
    if accepted is None:
        accepted, _ = gate.recv_pbx(pbx, gate.status_for(200, "INVITE", call_id))
    assert base.fields(accepted, "To") == pbx_to(ws_ok, udp)
    pbx.sendto(gate.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), (gate.HOST, udp))
    ack = ws.recv()
    assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]


def bye_dialog(ws, branch, ws_ok, pbx, call_id):
    ws.send(gate.ws_bye(branch, ws_ok))
    bye, peer = gate.recv_pbx(pbx, lambda msg: msg.startswith("BYE ") and base.fields(msg, "Call-ID") == [call_id])
    pbx.sendto(base.pbx_reply(bye, 200), peer)
    assert ws.recv().startswith("SIP/2.0 200 ")


def ack_and_bye(ws, branch, ws_ok, pbx, udp, call_id):
    ack_dialog(ws, ws_ok, pbx, udp, call_id)
    bye_dialog(ws, branch, ws_ok, pbx, call_id)


def scenario(mode, *, call_id=None, wait_hook=None):
    def run(root, key, process, logpath, udp, ws_port, pbx, clients):
        current_id = call_id or mode + "-" + secrets.token_hex(8) + "@parking.invalid"
        return run_call(root, key, process, logpath, udp, ws_port, pbx, clients, current_id)

    def run_call(root, key, process, logpath, udp, ws_port, pbx, clients, call_id):
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        target = (gate.HOST, udp)
        pbx.sendto(invite.encode(), target)
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
        gate.wait_event("invite", call_id)
        if wait_hook is not None:
            wait_hook(call_id)
        a = new_ws(ws_port, clients)
        overlap = mode == "first-pending"
        if overlap:
            hold = root / "hold-offline"
            hold.touch(exist_ok=False)
            started = time.monotonic()
        gate.register(a, pbx, 2, wake=hashlib.sha256(call_id.encode()).hexdigest())
        if overlap:
            b = new_ws(ws_port, clients)
            register_other(b, pbx, 3)
            assert time.monotonic() - started < 2, "first authorization expired"
            hold.unlink()
        first = branch_on(a, call_id)
        a.send(base.pbx_reply(first, 180).decode().replace(";tag=pbx", ";tag=device-a"))
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))

        if mode == "pinned":
            shared.sign(root, key, 1, 2, "typed-allow.wasm")
            os.kill(process.pid, signal.SIGHUP)
            shared.wait_log(logpath, "Routing generation rejected", 1, process)
            shared.sign(root, key, 1, 2, "typed-fork-deny.wasm")
            os.kill(process.pid, signal.SIGHUP)
            shared.wait_log(logpath, "Routing generation activated", 2, process)
        held = mode.startswith("held-")
        if held:
            hold = root / "hold-late"
            hold.touch(exist_ok=False)
            b = new_ws(ws_port, clients)
            started = time.monotonic()
            register_other(b, pbx, 3)
            while not (root / "late-approved").exists():
                assert process.poll() is None and time.monotonic() - started < 1.8, "no queued late grant"
                time.sleep(.01)
        if mode in ("after-success", "held-success"):
            ok = answer(a, first, "device-a", "m-alice@browser.invalid")
            ack_dialog(a, ok, pbx, udp, call_id)
        elif mode in ("after-cancel", "held-cancel"):
            pbx.sendto(gate.pbx_cancel(invite).encode(), target)
            gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", call_id))
            cancel = a.recv()
            assert cancel.startswith("CANCEL ") and base.fields(cancel, "Call-ID") == [call_id]
            a.send(base.pbx_reply(cancel, 200).decode())
            a.send(base.pbx_reply(first, 487).decode().replace(";tag=pbx", ";tag=device-a"))
            ack = a.recv()
            assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
            final, peer = gate.recv_pbx(pbx, gate.status_for(487, "INVITE", call_id))
            pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)

        if held:
            if mode == "held-expiry":
                time.sleep(2.1)
            elif mode == "held-disconnect":
                b.close()
                clients.remove(b)
                time.sleep(.15)
                b = new_ws(ws_port, clients)
            if mode != "held-expiry":
                assert time.monotonic() - started < 2, "decision expired before competing event"
            hold.unlink()
        elif not overlap:
            b = new_ws(ws_port, clients)
            register_other(b, pbx, 3)
        assert a.sock.getsockname() != b.sock.getsockname()
        if mode in ("winner-a", "winner-b", "two-successes", "pinned", "first-pending", "branch-limit"):
            second = branch_on(b, call_id)
            assert second.startswith(f"INVITE sip:{CONTACT_B};transport=ws SIP/2.0\r\n")
            assert base.fields(first, "Via")[0] != base.fields(second, "Via")[0]
            b.send(base.pbx_reply(second, 180).decode().replace(";tag=pbx", ";tag=device-b"))
            gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
            register_other(b, pbx, 4, refresh=True)
            if mode == "branch-limit":
                third = new_ws(ws_port, clients)
                register_other(third, pbx, 5, device="synthetic-device-3",
                               contact="m-alice@browser-c.invalid")
                gate.ws_expect_no_invite(third)
            gate.ws_expect_no_invite(a)
            gate.ws_expect_no_invite(b)
            winner, winning, contact, loser, losing = (
                (b, second, CONTACT_B, a, first) if mode == "winner-b" else
                (a, first, "m-alice@browser.invalid", b, second)
            )
            ok = answer(winner, winning, "device-b" if mode == "winner-b" else "device-a", contact)
            # The loser has sent provisional response, so native CANCEL is due.
            cancel = loser.recv()
            assert cancel.startswith("CANCEL ") and base.fields(cancel, "Call-ID") == [call_id]
            loser.send(base.pbx_reply(cancel, 200).decode())
            if mode == "two-successes":
                winner_response, _ = gate.recv_pbx(pbx, gate.status_for(200, "INVITE", call_id))
                late_ok = answer(loser, losing, "device-b", CONTACT_B)
                late_response, _ = gate.recv_pbx(pbx, lambda msg: gate.status_for(200, "INVITE", call_id)(msg) and base.fields(msg, "To") == pbx_to(late_ok, udp))
                ack_dialog(winner, ok, pbx, udp, call_id, winner_response)
                ack_dialog(loser, late_ok, pbx, udp, call_id, late_response)
                bye_dialog(winner, winning, ok, pbx, call_id)
                bye_dialog(loser, losing, late_ok, pbx, call_id)
            else:
                tag = "device-a" if mode == "winner-b" else "device-b"
                loser.send(base.pbx_reply(losing, 487).decode().replace(";tag=pbx", ";tag=" + tag))
                ack = loser.recv()
                assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
                ack_and_bye(winner, winning, ok, pbx, udp, call_id)
        else:
            gate.ws_expect_no_invite(b)
            if mode in ("after-success", "held-success"):
                bye_dialog(a, first, ok, pbx, call_id)
            elif mode not in ("after-cancel", "held-cancel"):
                ok = answer(a, first, "device-a", "m-alice@browser.invalid")
                ack_and_bye(a, first, ok, pbx, udp, call_id)
        gate.ws_expect_no_invite(a)
        gate.ws_expect_no_invite(b)
        if mode == "branch-limit":
            gate.ws_expect_no_invite(third)
        assert len(gate.events("invite", call_id)) == 1
        assert len(gate.events("cancel", call_id)) == 1
        assert process.poll() is None
        print("PASS late fork " + mode, flush=True)
    return run


def main():
    names = ("typed-allow.wasm", "typed-fork-allow.wasm", "typed-fork-deny.wasm", "typed-fork-trap.wasm")
    if len(sys.argv) != len(names) + 2:
        raise SystemExit("usage: late_fork_wire.py KSIP_BINARY " + " ".join(names))
    executable = sys.argv[1]
    artifacts = dict(zip(names, sys.argv[2:]))
    original = sys.argv
    try:
        for component, mode in (
            (names[1], "winner-a"), (names[1], "winner-b"),
            (names[1], "two-successes"), (names[1], "after-success"),
            (names[1], "after-cancel"), (names[0], "legacy"),
            (names[2], "deny"), (names[3], "trap"), (names[1], "pinned"),
            (names[1], "branch-limit"),
        ):
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            components = (component, names[0], names[2]) if mode == "pinned" else (component,)
            sys.argv = [original[0], executable, *(artifacts[name] for name in components)]
            shared.main(scenario(mode), components)
    finally:
        sys.argv = original


if __name__ == "__main__":
    main()
