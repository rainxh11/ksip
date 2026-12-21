"""Synthetic C# feasibility checks against a packaged KSIP instance."""
import json
import re
import socket
import subprocess
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path

ARTIFACTS = Path("/artifacts")
ARTIFACTS.mkdir(parents=True, exist_ok=True)
for old in ARTIFACTS.glob("*.log"):
    if old.name != "strict.log":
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


def main():
    host = "csharp-router"
    if case("csharp/readiness", lambda: readiness(host)):
        for scenario in ("options", "unknown"):
            case(f"csharp/sipp-{scenario}", lambda scenario=scenario: run_sipp(host, scenario))
        for name, operation in [
            ("options", lambda: response(host, "OPTIONS", 200)),
            ("unknown", lambda: response(host, "UNKNOWN", 405)),
            ("trap", lambda: response(host, "TRAP", 500)),
            ("post-trap", lambda: response(host, "OPTIONS", 200)),
        ]:
            case(f"csharp/{name}", operation)
    failures = sum(item["error"] is not None for item in RESULTS)
    suite = ET.Element("testsuite", name="ksip-csharp", tests=str(len(RESULTS)), failures=str(failures))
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
