"""Isolated real-process typed parking policy gate; run in Docker --network none.

Arguments are the KSIP executable followed by typed allow, deny, trap,
oversize, schema-mismatch, reject, legacy allow, registration-only and bad-signature components,
in that order. The allow fixture must validate its saved state on resume.
Deny and trap must grant
the initial request and fail only when the parked call is resumed.
"""
import hashlib
import os
import secrets
import signal
import sys
import time

import reload_wire as shared
import resume_wire

gate = shared.gate
base = shared.base


def pinned_scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
    # The existing scenario owns the signed swaps and checks the complete
    # WS/UDP dialog, denial, trap, retransmission, and recovery behavior.
    for alias, typed in (("allow.wasm", "typed-allow.wasm"),
                         ("deny-inbound.wasm", "typed-deny.wasm"),
                         ("trap-inbound.wasm", "typed-trap.wasm")):
        (root / alias).write_bytes((root / typed).read_bytes())
    # A validly signed legacy candidate must not displace an active typed
    # generation. The subsequent typed resume checks prove service continuity.
    shared.sign(root, key, 1, 2, "legacy-allow.wasm")
    os.kill(process.pid, signal.SIGHUP)
    shared.wait_log(logpath, "Routing generation rejected", 1, process)
    print("PASS signed legacy downgrade rejected before typed resume", flush=True)
    shared.sign(root, key, 1, 2, "typed-mismatch.wasm")
    os.kill(process.pid, signal.SIGHUP)
    shared.wait_log(logpath, "Routing generation rejected", 2, process)
    print("PASS signed guest with an incompatible resume result rejected", flush=True)
    resume_wire.scenario(root, key, process, logpath, udp, ws_port, pbx, clients)


def admission_scenario(label):
    def scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
        call_id = label + "-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        pbx.sendto(invite.encode(), (gate.HOST, udp))
        final, peer = gate.recv_pbx(pbx, shared.response(403, call_id))
        ack = gate.pbx_non2xx_ack(invite, final).encode()
        pbx.sendto(ack, peer)
        pbx.sendto(invite.encode(), (gate.HOST, udp))
        replay, source = gate.recv_pbx(pbx, shared.response(403, call_id))
        assert source == peer and replay == final, "admission retransmission changed the final response"
        pbx.sendto(ack, peer)

        ws = base.Ws(ws_port)
        clients.append(ws)
        gate.register(ws, pbx, 2, wake=hashlib.sha256(call_id.encode()).hexdigest())
        gate.ws_expect_no_invite(ws)
        time.sleep(.3)
        assert not gate.events(call_id=call_id), "rejected admission emitted a call event"
        assert process.poll() is None, "server exited after typed admission failure"
        ws.close()
        clients.remove(ws)
        print("PASS typed " + label + " admission rejects and replay cannot wake or deliver", flush=True)
    return scenario


def upgrade_scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
    # Start with two earlier-ABI waits, then require typed admission for new
    # calls. A pinned legacy wake must not be interpreted as missing state.
    (root / "deny.wasm").write_bytes((root / "typed-reject.wasm").read_bytes())
    (root / "allow.wasm").write_bytes((root / "typed-allow.wasm").read_bytes())
    shared.legacy_scenario(root, key, process, logpath, udp, ws_port, pbx, clients)


def wake_scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
    # This exact component must also *allow* a registration in the race gate.
    call_id = "wake-" + secrets.token_hex(8) + "@parking.invalid"
    invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
    pbx.sendto(invite.encode(), (gate.HOST, udp))
    gate.recv_pbx(pbx, shared.response(180, call_id))
    gate.wait_event("invite", call_id)
    ws = base.Ws(ws_port)
    clients.append(ws)
    gate.register(ws, pbx, 2, wake=hashlib.sha256(call_id.encode()).hexdigest())
    final, peer = gate.recv_pbx(pbx, shared.response(503, call_id))
    pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
    gate.ws_expect_no_invite(ws)
    gate.wait_event("cancel", call_id)
    assert len(gate.events("invite", call_id)) == len(gate.events("cancel", call_id)) == 1
    assert process.poll() is None
    print("PASS registration-only policy denies a wake trigger", flush=True)


def main():
    names = ("typed-allow.wasm", "typed-deny.wasm", "typed-trap.wasm",
             "typed-oversize.wasm", "typed-schema.wasm", "typed-reject.wasm",
             "legacy-allow.wasm", "typed-registration-only.wasm", "typed-mismatch.wasm")
    if len(sys.argv) != len(names) + 2:
        raise SystemExit("usage: typed_wire.py KSIP_BINARY " + " ".join(names))
    executable = sys.argv[1]
    artifacts = dict(zip(names, sys.argv[2:]))
    original_argv = sys.argv
    try:
        for initial, scenario in (
            (names[0], pinned_scenario),
            (names[3], admission_scenario("oversize")),
            (names[4], admission_scenario("schema")),
            (names[5], admission_scenario("reject")),
            (names[7], wake_scenario),
            (names[6], upgrade_scenario),
        ):
            # main() uses the first component as the initial router. Reset its
            # in-memory mock gateway history between otherwise isolated runs.
            order = (initial,) + tuple(name for name in names if name != initial)
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            sys.argv = [original_argv[0], executable] + [artifacts[name] for name in order]
            shared.main(scenario, order)
    finally:
        sys.argv = original_argv


if __name__ == "__main__":
    main()
