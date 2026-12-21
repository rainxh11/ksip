"""Synthetic SIPp and UDP assertions; all output is written under /artifacts."""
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
for name in ("junit.xml", "results.json", "responses.log", "sipp-options.log",
             "sipp-max-forwards.log", "sipp-message.log", "sipp-extension.log", "sipp-compact.log"):
    (ARTIFACTS / name).unlink(missing_ok=True)
SERVER = ("ksip", 5060)
RESULTS = []
TRACE = []


def request(method="OPTIONS", uri="sip:health@localhost", hops="70", *,
            via="SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-probe",
            cseq=None, extra="", compact=False):
    names = ("v", "f", "t", "i", "l") if compact else ("Via", "From", "To", "Call-ID", "Content-Length")
    v, f, t, i, length = names
    cseq = cseq if cseq is not None else f"1 {method}"
    return (f"{method} {uri} SIP/2.0\r\n{v}: {via}\r\n"
            f"{f}: <sip:a@localhost>;tag=1\r\n{t}: <sip:b@localhost>\r\n"
            f"{i}: lab-probe\r\nCSeq: {cseq}\r\nMax-Forwards: {hops}\r\n"
            f"{extra}{length}: 0\r\n\r\n").encode()


def exchange(data, timeout=0.5):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(data, SERVER)
        try:
            response = sock.recv(65535)
        except TimeoutError:
            return None
    return response


def response(data, status, *, allow=False):
    result = exchange(data)
    assert result is not None, f"expected {status}, received no response"
    text = result.decode("ascii")
    TRACE.append(text)
    lines = text.split("\r\n")
    assert lines[0].startswith(f"SIP/2.0 {status} "), lines[0]
    assert re.search(r"(?im)^(?:To|t):[^\r\n]*;tag=[A-Za-z0-9._~-]+", text), text
    assert re.search(r"(?im)^(?:Via|v): ", text), text
    assert re.search(r"(?im)^CSeq: 1 [A-Z-]+\r?$", text), text
    assert re.search(r"(?im)^Content-Length: 0\r?$", text), text
    if allow:
        assert re.search(r"(?im)^Allow: OPTIONS\r?$", text), text
    return result


def silent(data):
    result = exchange(data)
    assert result is None, f"unexpected response: {result!r}"


def readiness():
    deadline = time.monotonic() + 10
    last = None
    while time.monotonic() < deadline:
        try:
            result = exchange(request(), timeout=0.25)
            if result and result.startswith(b"SIP/2.0 200 "):
                return
        except OSError as error:
            last = str(error)
        time.sleep(0.1)
    raise AssertionError(f"listener not ready within 10 seconds: {last}")


def run_sipp(name):
    command = ["sipp", "ksip:5060", "-sf", f"/lab/{name}.xml", "-m", "3", "-r", "10",
               "-timeout", "10s", "-timeout_error", "-nostdin"]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=20, check=False)
    except subprocess.TimeoutExpired as error:
        (ARTIFACTS / f"sipp-{name}.log").write_text(str(error), encoding="utf-8")
        raise AssertionError(f"SIPp {name} exceeded 20 seconds") from error
    (ARTIFACTS / f"sipp-{name}.log").write_text(result.stdout, encoding="utf-8")
    assert result.returncode == 0, f"SIPp {name} exit {result.returncode}; see log"
    assert re.search(r"Successful call\s*\|\s*\d+\s*\|\s*3\b", result.stdout), "expected three successful calls"
    assert re.search(r"Failed call\s*\|\s*\d+\s*\|\s*0\b", result.stdout), "unexpected failed calls"


def repeated_via():
    packet = request(extra="Via: SIP/2.0/UDP 127.0.0.2:5062;branch=z9hG4bK-second\r\n")
    first = response(packet, 200)
    second = response(packet, 200)
    assert first == second, "identical request should produce identical stateless response"
    vias = re.findall(rb"(?im)^Via: ([^\r\n]+)", first)
    assert vias == [b"SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-probe",
                    b"SIP/2.0/UDP 127.0.0.2:5062;branch=z9hG4bK-second"], vias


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
    if case("readiness", readiness):
        for name in ("options", "max-forwards", "message", "extension", "compact"):
            case("sipp-" + name, lambda name=name: run_sipp(name))
        case("options-headers", lambda: response(request(), 200))
        case("exhausted-hops", lambda: response(request(hops="0"), 483))
        case("message-allow", lambda: response(request("MESSAGE"), 405, allow=True))
        case("extension-allow", lambda: response(request("X-ROUTE"), 405, allow=True))
        case("compact-headers", lambda: response(request(compact=True), 200))
        case("repeated-via-retransmission", repeated_via)
        case("ack-silence", lambda: silent(request("ACK", hops="0")))
        case("nonlocal-silence", lambda: silent(request(uri="sip:external@example.org")))
        case("malformed-start", lambda: silent(b"malformed\r\n\r\n"))
        case("conflicting-length", lambda: silent(request(extra="Content-Length: 1\r\n")))
        case("malformed-via", lambda: silent(request(via="invalid via")))
        case("malformed-cseq", lambda: silent(request(cseq="1 INVITE")))
        case("oversize-headers", lambda: silent(request(extra="X-Large: " + "a" * 17000 + "\r\n")))
        case("valid-after-invalid", lambda: response(request(), 200))
    failures = sum(item["error"] is not None for item in RESULTS)
    suite = ET.Element("testsuite", name="ksip-sipp", tests=str(len(RESULTS)), failures=str(failures))
    for item in RESULTS:
        node = ET.SubElement(suite, "testcase", name=item["name"], time=str(item["seconds"]))
        if item["error"]:
            ET.SubElement(node, "failure", message="assertion failed").text = item["error"]
    ET.ElementTree(suite).write(ARTIFACTS / "junit.xml", encoding="utf-8", xml_declaration=True)
    (ARTIFACTS / "results.json").write_text(json.dumps(RESULTS, indent=2) + "\n", encoding="utf-8")
    (ARTIFACTS / "responses.log").write_text("\n--- response ---\n".join(TRACE), encoding="utf-8")
    print(f"RESULT tests={len(RESULTS)} failures={failures}", flush=True)
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())

