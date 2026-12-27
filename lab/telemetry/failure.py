"""Offline, real-process capture and deferred-routing fault controls."""
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

from check import decode, metrics
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "parking"))
import reload_wire
import resume_wire


def exercise(both_down):
    with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as udp, \
            socket.socket() as closed, socket.socket() as otlp:
        gate = reload_wire.gate
        with gate.Gateway.lock:
            gate.Gateway.requests.clear()
            gate.Gateway.error = None
        for sock in (closed, otlp, udp):
            sock.bind(("127.0.0.1", 0))
        hep = closed if both_down else udp
        cfg = Path(tmp) / "observe.toml"
        cfg.write_text(f'''metrics="127.0.0.1:19400"
[hep]
destination="127.0.0.1:{hep.getsockname()[1]}"
capture_id=1001
transport="{'tcp' if both_down else 'udp'}"
[otel]
destination="127.0.0.1:{otlp.getsockname()[1]}"
node_id="outage"
capacity=4
''')
        os.environ["KSIP_OBSERVABILITY"] = str(cfg)
        frames = []
        done = threading.Event()
        udp.settimeout(.15)

        def collect():
            while not done.is_set():
                try:
                    frames.append(udp.recv(65535))
                except socket.timeout:
                    pass

        def scenario(*args):
            resume_wire.scenario(*args)
            time.sleep(.3)
            m = metrics()
            assert m["ksip_otel_dropped"] > 0 and m["ksip_otel_accepted"] == 0
            assert m["retained"] == m["bytes"] == m["send_errors"] == 0, m
            if both_down:
                assert not frames and m["unavailable"] > 0 and m["sent"] == 0
            else:
                assert len(frames) == m["sent"] > 0
                for secret in [gate.TOKEN, gate.PASSWORD, gate.BASIC, gate.PUSH_SECRET, gate.PUSH_TOKEN]:
                    assert all(secret.encode() not in frame for frame in frames)
                records = [decode(frame, expected_call=None) for frame in frames]
                for label in (b"pinned-deny-", b"pinned-trap-"):
                    related = [r for r in records if b"Call-ID: " + label in r[15]]
                    assert any(r[15].startswith(b"INVITE ") for r in related)
                    assert any(r[15].startswith(b"SIP/2.0 503 ") for r in related)
                    assert not any(r[2] == b"\x06" and r[15].startswith(b"INVITE ") for r in related)
            print("PASS", "both sinks unavailable" if both_down else "OTLP unavailable",
                  "HEP local writes", m["sent"], "HEP unavailable", m["unavailable"],
                  "trace losses", m["ksip_otel_dropped"])

        names = ("allow.wasm", "deny-inbound.wasm", "trap-inbound.wasm")
        sys.argv = [__file__, "/cache/forge-target/debug/ksip", *("/generations/" + n for n in names)]
        receiver = threading.Thread(target=collect)
        receiver.start()
        try:
            reload_wire.main(scenario, names)
        finally:
            done.set()
            receiver.join()


if __name__ == "__main__":
    for offline in (False, True):
        exercise(offline)
