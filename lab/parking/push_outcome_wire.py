"""Push outcome races against real KSIP over isolated Docker loopback.

Usage: python3 -Bu lab/parking/push_outcome_wire.py KSIP_BINARY COMPONENT
"""
import hashlib
import os
from pathlib import Path
import secrets
import tempfile
import socket
import subprocess
import sys
import threading
import time

import reload_wire as shared

base = shared.base
gate = shared.gate
ZERO = (202, b'{"accepted":true,"target_count":0}')
ACCEPT = (202, b'{"accepted":true,"target_count":1}')


def receive(pbx, predicate, call_id, final):
    def checked(message):
        if (base.fields(message, "Call-ID") == [call_id]
                and base.fields(message, "CSeq") == ["1 INVITE"]
                and message.startswith("SIP/2.0 ")):
            status = int(message.split(" ", 2)[1])
            assert status < 200 or status == final, f"contradictory final {status}"
        return predicate(message)
    return gate.recv_pbx(pbx, checked)


def scenario(mode, *, announce=True):
    def run(root, key, process, logpath, udp, ws_port, pbx, clients):
        entered = threading.Event()
        release = threading.Event()
        returned = threading.Event()
        call_id = mode + "-" + secrets.token_hex(8) + "@parking.invalid"
        address = (gate.HOST, udp)

        def reply(payload):
            if payload.get("call_id") != call_id or payload.get("event_type") != "invite":
                return ACCEPT
            entered.set()
            try:
                if mode in ("cancel", "branch"):
                    assert release.wait(1.8), "gateway race barrier timed out"
                return None if mode == "unknown" else ZERO
            finally:
                returned.set()

        gate.Gateway.call_reply = staticmethod(reply)
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        ws = None
        try:
            pbx.sendto(invite.encode(), address)
            ringing, _ = gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
            assert ";tag=" in base.fields(ringing, "To")[0]
            assert entered.wait(5), "gateway did not receive wake"

            if mode == "zero":
                final, peer = receive(pbx, gate.status_for(480, "INVITE", call_id), call_id, 480)
                assert base.fields(final, "To") == base.fields(ringing, "To")
                pbx.sendto(invite.encode(), address)
                replay, source = receive(pbx, gate.status_for(480, "INVITE", call_id), call_id, 480)
                assert replay == final and source == peer
                pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
                gate.wait_event("cancel", call_id)
                ws = base.Ws(ws_port); clients.append(ws)
                gate.register(ws, pbx, 2, wake=hashlib.sha256(call_id.encode()).hexdigest())
                gate.ws_expect_no_invite(ws)
            elif mode == "cancel":
                pbx.sendto(gate.pbx_cancel(invite).encode(), address)
                receive(pbx, gate.status_for(200, "CANCEL", call_id), call_id, 487)
                final, peer = receive(pbx, gate.status_for(487, "INVITE", call_id), call_id, 487)
                pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
                release.set()
                assert returned.wait(2)
                gate.wait_event("cancel", call_id)
                pbx.sendto(invite.encode(), address)
                replay, _ = receive(pbx, gate.status_for(487, "INVITE", call_id), call_id, 487)
                assert replay == final
                pbx.sendto(gate.pbx_non2xx_ack(invite, replay).encode(), address)
            else:
                if mode == "unknown":
                    assert returned.wait(2)
                    pbx.sendto(invite.encode(), address)
                    replay, _ = receive(pbx, gate.status_for(180, "INVITE", call_id), call_id, 200)
                    assert replay == ringing
                ws = base.Ws(ws_port); clients.append(ws)
                gate.register(ws, pbx, 2, wake=hashlib.sha256(call_id.encode()).hexdigest())
                branch = ws.recv()
                assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [call_id]
                rr = base.fields(branch, "Record-Route")
                assert len(rr) == 1
                accepted_ws = base.pbx_reply(branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {rr[0]}\r\n").decode()
                ws.send(accepted_ws)
                accepted, _ = receive(pbx, gate.status_for(200, "INVITE", call_id), call_id, 200)
                if mode == "branch":
                    release.set()
                    assert returned.wait(2)
                pbx.sendto(gate.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), address)
                ack = ws.recv()
                assert ack.startswith("ACK ") and base.fields(ack, "Call-ID") == [call_id]
                ws.send(gate.ws_bye(branch, accepted_ws))
                bye, peer = receive(pbx, lambda m: m.startswith("BYE ") and base.fields(m, "Call-ID") == [call_id], call_id, 200)
                pbx.sendto(base.pbx_reply(bye, 200), peer)
                assert ws.recv().startswith("SIP/2.0 200 ")
                gate.wait_event("cancel", call_id)
                gate.ws_expect_no_invite(ws)

            # Detect a contradictory late INVITE final, while allowing ordinary retransmissions.
            until = time.monotonic() + .5
            expected = 480 if mode == "zero" else 487 if mode == "cancel" else 200
            while time.monotonic() < until:
                pbx.settimeout(max(.01, until - time.monotonic()))
                try:
                    packet, _ = pbx.recvfrom(65535)
                except socket.timeout:
                    break
                message = packet.decode()
                if base.fields(message, "Call-ID") == [call_id] and base.fields(message, "CSeq") == ["1 INVITE"] and message.startswith("SIP/2.0 "):
                    status = int(message.split(" ", 2)[1])
                    assert status < 200 or status == expected, f"contradictory final {status}"
            pbx.settimeout(5)
            assert len(gate.events("invite", call_id)) == 1, "duplicate wake"
            assert len(gate.events("cancel", call_id)) == 1, "duplicate cancellation"
            ids = (root / "push.journal").read_text().splitlines()
            assert len(ids) == len(set(ids)), "duplicate effect reservation"
            fingerprint = hashlib.sha256(call_id.encode()).hexdigest()
            assert ids.count("wake:" + fingerprint) == 1
            assert ids.count("cancel:" + fingerprint) == 1
            assert process.poll() is None
            if announce:
                print("PASS push outcome " + mode, flush=True)
        finally:
            release.set()
            gate.Gateway.call_reply = None
    return run


def capacity_scenario(slots, *, limit=4096):
    def run(root, key, process, logpath, udp, ws_port, pbx, clients):
        journal = root / "push.journal"
        # Prove the offline operator tool honors the Rust owner's live lock.
        audit = Path(__file__).resolve().parents[2] / "scripts" / "push_journal_audit.py"
        result = subprocess.run([sys.executable, "-B", audit, journal],
                                capture_output=True, timeout=4, check=False)
        assert result.returncode == 1 and not result.stdout
        assert result.stderr.strip() == b"Journal unavailable or invalid"
        before = journal.read_text().splitlines()
        assert len(before) == len(set(before)) == limit - slots
        assert before[-1].startswith("reg-")
        call_id = "capacity-" + secrets.token_hex(8) + "@parking.invalid"
        fingerprint = hashlib.sha256(call_id.encode()).hexdigest()
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        address = (gate.HOST, udp)
        gate.Gateway.call_reply = staticmethod(lambda payload: ZERO)
        try:
            pbx.sendto(invite.encode(), address)
            if slots >= 2:
                ringing, _ = receive(pbx, gate.status_for(180, "INVITE", call_id), call_id, 480)
                final, peer = receive(pbx, gate.status_for(480, "INVITE", call_id), call_id, 480)
                assert base.fields(ringing, "To") == base.fields(final, "To")
                gate.wait_event("invite", call_id)
                gate.wait_event("cancel", call_id)
            else:
                final, peer = receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
            pbx.sendto(invite.encode(), address)
            expected = 480 if slots >= 2 else 503
            replay, source = receive(pbx, gate.status_for(expected, "INVITE", call_id), call_id, expected)
            assert replay == final and source == peer
            pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
            time.sleep(.5)
            after = journal.read_text().splitlines()
            if slots >= 2:
                assert after == before + ["wake:" + fingerprint, "cancel:" + fingerprint]
                assert len(gate.events("invite", call_id)) == 1
                assert len(gate.events("cancel", call_id)) == 1
            else:
                assert after == before
                assert not gate.events(), "dispatch despite insufficient journal capacity"
            assert len(after) == len(set(after))
            assert process.poll() is None
            report = logpath.read_text()
            for warning in ("Push journal at 95 percent", "Push journal cannot reserve another wake"):
                lines = [line for line in report.splitlines() if warning in line]
                assert len(lines) == 1 and f"limit={limit:,}" in lines[0].split(), warning
                assert fingerprint not in lines[0]
            print(f"PASS journal capacity with {slots} slot(s) remaining", flush=True)
        finally:
            gate.Gateway.call_reply = None
    return run


def competing_wake(root, key, process, logpath, udp, ws_port, pbx, clients, *, limit=4096):
    # A lost reply leaves one wake ID and one protected cancellation slot.
    # Two physical entries remain, but a second wake cannot have both.
    journal = root / "push.journal"
    before = journal.read_text().splitlines()
    assert len(before) == limit - 3
    address = (gate.HOST, udp)
    first, second = (secrets.token_hex(12) + "@parking.invalid" for _ in range(2))
    fingerprint = hashlib.sha256(first.encode()).hexdigest()
    pending = gate.pbx_invite(udp, first, "z9hG4bK-" + secrets.token_hex(8))
    other = gate.pbx_invite(udp, second, "z9hG4bK-" + secrets.token_hex(8))

    def reply(payload):
        if payload["call_id"] == first and payload["event_type"] == "invite":
            return None
        return ACCEPT

    gate.Gateway.call_reply = staticmethod(reply)
    try:
        pbx.sendto(pending.encode(), address)
        ringing, _ = receive(pbx, gate.status_for(180, "INVITE", first), first, 487)
        gate.wait_event("invite", first)
        pbx.sendto(other.encode(), address)
        denied, peer = receive(pbx, gate.status_for(503, "INVITE", second), second, 503)
        pbx.sendto(gate.pbx_non2xx_ack(other, denied).encode(), peer)
        pbx.sendto(gate.pbx_cancel(pending).encode(), address)
        receive(pbx, gate.status_for(200, "CANCEL", first), first, 487)
        ended, peer = receive(pbx, gate.status_for(487, "INVITE", first), first, 487)
        assert base.fields(ringing, "To") == base.fields(ended, "To")
        pbx.sendto(gate.pbx_non2xx_ack(pending, ended).encode(), peer)
        gate.wait_event("cancel", first)
        assert len(gate.events("invite", first)) == len(gate.events("cancel", first)) == 1
        assert not gate.events(call_id=second)
        assert journal.read_text().splitlines() == before + ["wake:" + fingerprint, "cancel:" + fingerprint]
        assert process.poll() is None
        print("PASS competing wake cannot consume uncertain call cancellation capacity", flush=True)
    finally:
        gate.Gateway.call_reply = None


def journal_failure(root, key, process, logpath, udp, ws_port, pbx, clients):
    journal = root / "push.journal"
    original = journal.read_bytes()
    assert len(original) == 65536 + 69 and original.splitlines()[-1].startswith(b"reg-")
    address = (gate.HOST, udp)
    for attempt in range(2):
        call_id = "journal-" + secrets.token_hex(8) + "@parking.invalid"
        invite = gate.pbx_invite(udp, call_id, "z9hG4bK-" + secrets.token_hex(8))
        pbx.sendto(invite.encode(), address)
        if attempt == 0:
            # The journal accepted the reservation but failed its actual write.
            ringing, _ = receive(pbx, gate.status_for(180, "INVITE", call_id), call_id, 503)
        final, peer = receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
        if attempt == 0:
            assert base.fields(ringing, "To") == base.fields(final, "To")
        pbx.sendto(invite.encode(), address)
        replay, source = receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
        assert replay == final and source == peer
        pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
    assert not gate.events() and journal.read_bytes() == original
    assert process.poll() is None
    shared.wait_log(logpath, "Push journal write failed", 1, process)
    assert logpath.read_text().count("Push journal write failed") == 1
    print("PASS journal write failure and subsequent admission fail closed without dispatch", flush=True)


def run_crash_recovery(*, initial_records=0, journal_max_ids=None):
    call_id = "restart-" + secrets.token_hex(8) + "@parking.invalid"
    branch = "z9hG4bK-" + secrets.token_hex(8)
    reservation = "wake:" + hashlib.sha256(call_id.encode()).hexdigest()

    def before(root, key, process, logpath, udp, ws_port, pbx, clients):
        gate.Gateway.call_reply = staticmethod(lambda payload: None)
        invite = gate.pbx_invite(udp, call_id, branch)
        pbx.sendto(invite.encode(), (gate.HOST, udp))
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", call_id))
        gate.wait_event("invite", call_id)
        assert (root / "push.journal").read_text().splitlines().count(reservation) == 1

    def after(root, key, process, logpath, udp, ws_port, pbx, clients):
        gate.Gateway.call_reply = None
        invite = gate.pbx_invite(udp, call_id, branch)
        address = (gate.HOST, udp)
        pbx.sendto(invite.encode(), address)
        final, peer = receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
        pbx.sendto(invite.encode(), address)
        replay, source = receive(pbx, gate.status_for(503, "INVITE", call_id), call_id, 503)
        assert replay == final and source == peer
        pbx.sendto(gate.pbx_non2xx_ack(invite, final).encode(), peer)
        # A separate call must still reach the gateway on the new process.
        scenario("zero", announce=False)(root, key, process, logpath, udp, ws_port, pbx, clients)
        assert len(gate.events("invite", call_id)) == 1 and not gate.events("cancel", call_id)
        assert (root / "push.journal").read_text().splitlines().count(reservation) == 1
        print("PASS restart after lost reply suppresses replay and allows a fresh wake", flush=True)

    with gate.Gateway.lock:
        gate.Gateway.requests.clear()
        gate.Gateway.error = None
    shared.main(before, ("allow.wasm",), after_crash=after, initial_records=initial_records,
                journal_max_ids=journal_max_ids)


def run_failed_writer():
    # Set a real kernel file-size limit in the disposable child only. Leave
    # room for server logs and exactly one initial registration reservation.
    with tempfile.TemporaryDirectory(prefix="ksip-journal-") as tmp:
        adapter = Path(tmp) / "limit"
        adapter.write_text("""#!/usr/bin/env python3
import os, resource, signal, sys
from pathlib import Path
assert sys.argv[1] == "--config"
journal = Path(sys.argv[2]).with_name("push.journal")
with journal.open("xb") as out:
    journal.chmod(0o600)
    for i in range(512):
        out.write(f"{i:0127d}\\n".encode())
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (65536 + 69, 65536 + 69))
os.execv(os.environ["KSIP_WIRE_EXEC"], ["ksip", *sys.argv[1:]])
""")
        adapter.chmod(0o700)
        executable = sys.argv[1]
        os.environ["KSIP_WIRE_EXEC"] = str(Path(executable).resolve())
        sys.argv[1] = str(adapter)
        try:
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            shared.main(journal_failure, ("allow.wasm",))
        finally:
            sys.argv[1] = executable
            del os.environ["KSIP_WIRE_EXEC"]


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    try:
        for mode in ("zero", "unknown", "cancel", "branch"):
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            shared.main(scenario(mode), ("allow.wasm",))
        for slots in (1, 2):
            with gate.Gateway.lock:
                gate.Gateway.requests.clear()
                gate.Gateway.error = None
            shared.main(capacity_scenario(slots), ("allow.wasm",), initial_records=4095 - slots)
        with gate.Gateway.lock:
            gate.Gateway.requests.clear()
            gate.Gateway.error = None
        shared.main(competing_wake, ("allow.wasm",), initial_records=4092)
        run_failed_writer()
        run_crash_recovery()
    finally:
        gate.Gateway.call_reply = None


if __name__ == "__main__":
    main()
