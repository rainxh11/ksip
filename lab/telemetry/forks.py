"""Isolated real-process fork observations, with local HEP and OTLP sinks."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from check import decode, metrics
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "parking"))
import late_fork_wire as late
import live_fork_wire as live

gate, base, shared = live.gate, live.base, live.shared
SECRETS = tuple(x.encode() for x in (gate.TOKEN, gate.PASSWORD, gate.BASIC,
                                     gate.PUSH_SECRET, gate.PUSH_TOKEN))


class Sink(BaseHTTPRequestHandler):
    records = []

    def do_POST(self):
        assert self.path == "/v1/traces"
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert not any(secret in body for secret in SECRETS)
        Sink.records.extend(scope["spans"] for resource in json.loads(body)["resourceSpans"]
                            for scope in resource["scopeSpans"])
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


def attrs(span):
    return {a["key"]: a["value"]["stringValue"] for a in span["attributes"]}


def duplicate(root, key, process, logpath, udp, ws_port, pbx, clients):
    a = late.new_ws(ws_port, clients)
    gate.register(a, pbx, 2, full=True)
    b = late.new_ws(ws_port, clients)
    late.register_other(b, pbx, 3)
    late.register_other(b, pbx, 4, refresh=True)
    cid = "duplicate-" + os.urandom(8).hex() + "@parking.invalid"
    invite = gate.pbx_invite(udp, cid, "z9hG4bK-" + os.urandom(8).hex())
    target = (gate.HOST, udp)
    pbx.sendto(invite.encode(), target)
    branches = [(a, live.CONTACT_A, "device-a", late.branch_on(a, cid)),
                (b, late.CONTACT_B, "device-b", late.branch_on(b, cid))]
    pbx.sendto(invite.encode(), target)
    live.no_parking_response(pbx, cid)
    for ws, _, tag, branch in branches:
        ws.send(base.pbx_reply(branch, 180).decode().replace(";tag=pbx", ";tag=" + tag))
        gate.recv_pbx(pbx, gate.status_for(180, "INVITE", cid))
    gate.ws_expect_no_invite(a)
    gate.ws_expect_no_invite(b)
    ws, contact, tag, branch = branches[0]
    ok = late.answer(ws, branch, tag, contact)
    live.cancel_branch(b, branches[1][3], cid, "device-b")
    late.ack_and_bye(ws, branch, ok, pbx, udp, cid)
    assert not gate.events(), "live retransmission emitted a push"
    print("PASS live fork duplicate INVITE and REGISTER", flush=True)


def exercise(mode, binary, component):
    with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as hep:
        hep.bind(("127.0.0.1", 0))
        hep.settimeout(.1)
        Sink.records = []
        sink = ThreadingHTTPServer(("127.0.0.1", 0), Sink)
        worker = threading.Thread(target=sink.serve_forever, daemon=True)
        worker.start()
        frames, done = [], threading.Event()
        def collect():
            while not done.is_set():
                try:
                    frames.append(hep.recv(65535))
                except socket.timeout:
                    pass
        collector = threading.Thread(target=collect)
        collector.start()
        cfg = Path(tmp) / "observer.toml"
        cfg.write_text(f'''metrics="127.0.0.1:19400"
[hep]
destination="127.0.0.1:{hep.getsockname()[1]}"
capture_id=1001
transport="udp"
[otel]
destination="127.0.0.1:{sink.server_port}"
node_id="fork-lab"
capacity=4096
''')
        previous = os.environ.get("KSIP_OBSERVABILITY")
        os.environ["KSIP_OBSERVABILITY"] = str(cfg)
        with gate.Gateway.lock:
            gate.Gateway.requests.clear()
            gate.Gateway.error = None
        scenario = duplicate if mode == "duplicate" else (late.scenario(mode[5:]) if mode.startswith("late-") else live.scenario(mode))
        def checked(*args):
            scenario(*args)
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                m = metrics()
                if m["ksip_otel_queued"] == 0 and m["retained"] == 0:
                    time.sleep(.2)
                    break
                time.sleep(.05)
            m = metrics()
            assert m["ksip_otel_dropped"] == 0 and m["ksip_otel_queued"] == 0, m
            assert m["unavailable"] == m["quota"] == m["invalid"] == 0, m
        try:
            sys.argv = [__file__, binary, component]
            shared.main(checked, (Path(component).name,))
        finally:
            if previous is None:
                os.environ.pop("KSIP_OBSERVABILITY", None)
            else:
                os.environ["KSIP_OBSERVABILITY"] = previous
            done.set(); collector.join(); sink.shutdown(); worker.join(); sink.server_close()
        assert all(not any(secret in frame for secret in SECRETS) for frame in frames)
        records = [decode(frame, expected_call=None) for frame in frames]
        prefix = (mode.removeprefix("late-") + "-").encode()
        calls = [r for r in records if b"Call-ID: " + prefix in r[15]]
        assert calls, mode
        ws_invites = [r for r in calls if r[2] == b"\x06" and r[15].startswith(b"INVITE ")]
        expected = 1 if mode == "late-after-success" else 2
        assert len(ws_invites) == expected, (mode, len(ws_invites))
        vias = [base.fields(r[15].decode(), "Via")[0] for r in ws_invites]
        assert len(set(vias)) == expected
        if mode == "duplicate":
            assert sum(r[2] == b"\x11" and r[15].startswith(b"INVITE ") for r in calls) >= 2
        if mode in ("cancel", "crossed"):
            assert any(r[2] == b"\x06" and r[15].startswith(b"CANCEL ") for r in calls)
        spans = [span for batch in Sink.records for span in batch]
        traces = {s["traceId"] for s in spans if s["name"] == "sip.ingress" and attrs(s).get("sip.method") == "INVITE"}
        assert len(traces) == 1, (mode, len(traces))
        events = [s for s in spans if s["traceId"] in traces]
        assert any(s["name"] == "sip.egress" and attrs(s).get("sip.method") == "INVITE" for s in events)
        if not mode.startswith("late-"):
            assert not any(s["name"] in ("ksip.deferred.wait", "ksip.push.submit") for s in events)
        else:
            assert sum(s["name"] == "ksip.deferred.wait" for s in events) == 1
            assert sum(s["name"] == "ksip.push.submit" for s in events) == 1
        print(f"PASS HEP/OTLP {mode}: {len(calls)} call captures, {len(events)} correlated spans", flush=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: forks.py KSIP_BINARY GENERATIONS_DIR")
    binary, directory = sys.argv[1:]
    for mode in ("winner-a", "cancel", "crossed", "duplicate", "late-after-success", "late-two-successes"):
        component = "typed-fork-allow.wasm" if mode.startswith("late-") else "typed-live-allow.wasm"
        exercise(mode, binary, str(Path(directory) / component))
    print("PASS 6 isolated fork observation cases", flush=True)


if __name__ == "__main__":
    main()
