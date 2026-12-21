"""Synthetic phase 2 routing checks against both packaged KSIP instances."""
import json
import re
import socket
import subprocess
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path

ARTIFACTS = Path("/artifacts")
ARTIFACTS.mkdir(parents=True, exist_ok=True)
for old in ARTIFACTS.glob("*.log"):
    old.unlink()
for name in ("junit.xml", "results.json"):
    (ARTIFACTS / name).unlink(missing_ok=True)
RESULTS = []
TRACE = []
ROUTE = "sip:route@sip.lab.invalid"


def request(method="OPTIONS", uri=ROUTE, extra=""):
    return (f"{method} {uri} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-{method}\r\n"
            "From: <sip:alice@localhost>;tag=lab\r\n"
            "To: <sip:route@sip.lab.invalid>\r\n"
            f"Call-ID: lab-{method}\r\nCSeq: 1 {method}\r\n"
            f"Max-Forwards: 70\r\n{extra}Content-Length: 0\r\n\r\n").encode()


def exchange(host, packet, timeout=3):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (host, 5060))
        try:
            return sock.recv(65535)
        except TimeoutError:
            return None


def response(host, method, status, extra="", uri=ROUTE):
    packet = exchange(host, request(method, uri, extra))
    assert packet is not None, f"{method}: expected {status}, no response"
    text = packet.decode("ascii")
    TRACE.append(f"{host} {method}:\n{text}")
    lines = text.split("\r\n")
    assert lines[0].startswith(f"SIP/2.0 {status} "), lines[0]
    assert re.search(rf"(?im)^CSeq: 1 {re.escape(method)}\r?$", text), text
    assert re.search(r"(?im)^Content-Length: 0\r?$", text), text
    assert not re.search(r"(?im)^X-Ksip-Stage:", text), "private staged edit leaked"
    assert not re.search(r"(?im)^Injected:", text), "injected header leaked"
    return text


def readiness(host):
    deadline = time.monotonic() + 30
    last = None
    while time.monotonic() < deadline:
        try:
            packet = exchange(host, request(uri="sip:health@localhost"), 0.25)
            if packet and packet.startswith(b"SIP/2.0 200 "):
                return
        except OSError as error:
            last = str(error)
        time.sleep(0.1)
    raise AssertionError(f"{host} not ready within 30 seconds: {last}")


def run_sipp(host, scenario):
    command = ["sipp", f"{host}:5060", "-sf", f"/lab/{scenario}.xml", "-m", "3", "-r", "10",
               "-timeout", "10s", "-timeout_error", "-nostdin"]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=20, check=False)
    except subprocess.TimeoutExpired as error:
        (ARTIFACTS / f"{host}-{scenario}.log").write_text(str(error), encoding="utf-8")
        raise AssertionError("SIPp timed out") from error
    (ARTIFACTS / f"{host}-{scenario}.log").write_text(result.stdout, encoding="utf-8")
    assert result.returncode == 0, f"SIPp {scenario} exit {result.returncode}"
    assert re.search(r"Successful call\s*\|\s*\d+\s*\|\s*3\b", result.stdout), "expected three successes"
    assert re.search(r"Failed call\s*\|\s*\d+\s*\|\s*0\b", result.stdout), "unexpected failures"


def case(name, operation):
    start = time.monotonic()
    error = None
    try:
        operation()
    except Exception:
        error = traceback.format_exc()
        print(f"FAIL {name}: {error}", flush=True)
    else:
        print(f"PASS {name}", flush=True)
    RESULTS.append({"name": name, "seconds": round(time.monotonic() - start, 3), "error": error})
    return error is None


def concurrent_loop(host):
    failures = []
    def run_loop():
        try:
            response(host, "LOOP", 500)
        except Exception:
            failures.append(traceback.format_exc())
    worker = threading.Thread(target=run_loop, daemon=True)
    worker.start()
    time.sleep(0.02)
    response(host, "OPTIONS", 200)
    worker.join(timeout=4)
    assert not worker.is_alive(), "loop exceeded deadline"
    assert not failures, failures


def silent_ack(host):
    packet = exchange(host, request("ACK"), timeout=0.5)
    assert packet is None, f"ACK received response {packet!r}"


def main():
    for host in ("rust-router", "go-router"):
        if not case(f"{host}/readiness", lambda: readiness(host)):
            continue
        for scenario in ("options", "unknown"):
            case(f"{host}/sipp-{scenario}", lambda scenario=scenario: run_sipp(host, scenario))
        cases = [
            ("options", lambda: response(host, "OPTIONS", 200)),
            ("unknown", lambda: response(host, "UNKNOWN", 405)),
            ("trap", lambda: response(host, "TRAP", 500)),
            ("post-trap", lambda: response(host, "OPTIONS", 200)),
            ("loop", lambda: response(host, "LOOP", 500)),
            ("post-loop", lambda: response(host, "OPTIONS", 200)),
            ("concurrent-loop", lambda: concurrent_loop(host)),
            ("invalid-status", lambda: response(host, "INVALID", 500)),
            ("injected-reason", lambda: response(host, "INJECT", 500)),
            ("deny", lambda: response(host, "DENY", 403)),
            ("echo-denied", lambda: response(host, "ECHO", 403)),
            ("echo-allowed", lambda: response(host, "ECHO", 202, "X-Ksip-Test: yes\r\n")),
            ("stage-private", lambda: response(host, "STAGE", 202)),
            ("protected", lambda: response(host, "PROTECTED", 403)),
            ("ack-silence", lambda: silent_ack(host)),
            ("unmatched-cancel", lambda: response(host, "CANCEL", 481)),
            ("health", lambda: response(host, "OPTIONS", 200, uri="sip:health@localhost")),
            ("final-recovery", lambda: response(host, "OPTIONS", 200)),
        ]
        for name, operation in cases:
            case(f"{host}/{name}", operation)
    failures = sum(item["error"] is not None for item in RESULTS)
    suite = ET.Element("testsuite", name="ksip-routing", tests=str(len(RESULTS)), failures=str(failures))
    for item in RESULTS:
        node = ET.SubElement(suite, "testcase", name=item["name"], time=str(item["seconds"]))
        if item["error"]:
            ET.SubElement(node, "failure", message="assertion failed").text = item["error"]
    ET.ElementTree(suite).write(ARTIFACTS / "junit.xml", encoding="utf-8", xml_declaration=True)
    (ARTIFACTS / "results.json").write_text(json.dumps(RESULTS, indent=2) + "\n", encoding="utf-8")
    (ARTIFACTS / "responses.log").write_text("\n---\n".join(TRACE), encoding="utf-8")
    print(f"RESULT tests={len(RESULTS)} failures={failures}", flush=True)
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())



