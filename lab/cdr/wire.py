"""Synthetic UDP endpoints for the standalone CDR process acceptance."""
import json
import re
import socket
import sys
import time
import uuid
from pathlib import Path

KSIP = ("172.29.96.10", 5060)
SOURCE = ("172.29.96.20", 5061)


def fields(message, name):
    return re.findall(rf"(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)", message)


def field(message, name):
    values = fields(message, name)
    assert values, f"missing {name}"
    return values[0].strip()


def upstream():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("172.29.96.11", 5060))
        sock.settimeout(45)
        calls = set()
        while True:
            data, peer = sock.recvfrom(65535)
            msg = data.decode("ascii")
            method = msg.split(" ", 1)[0]
            if method not in ("INVITE", "ACK", "BYE"):
                continue
            calls.add(field(msg, "Call-ID"))
            assert len(calls) == 1, "unadmitted call reached upstream"
            if method == "ACK":
                continue
            to = field(msg, "To")
            if method == "INVITE" and ";tag=" not in to:
                to += ";tag=cdr-uas"
            headers = "".join(f"Via: {v}\r\n" for v in fields(msg, "Via"))
            headers += f"From: {field(msg, 'From')}\r\nTo: {to}\r\n"
            headers += f"Call-ID: {field(msg, 'Call-ID')}\r\nCSeq: {field(msg, 'CSeq')}\r\n"
            headers += "".join(f"Record-Route: {v}\r\n" for v in fields(msg, "Record-Route"))
            if method == "INVITE":
                headers += "Contact: <sip:100@172.29.96.11:5060>\r\n"
            sock.sendto(("SIP/2.0 200 OK\r\n" + headers + "Content-Length: 0\r\n\r\n").encode(), peer)


def request(method, callid, branch, to="<sip:100@sip.lab.invalid>",
            uri="sip:100@sip.lab.invalid", routes="", cseq=1):
    return (f"{method} {uri} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n"
            "From: <sip:caller@sip.lab.invalid>;tag=cdr-caller\r\n"
            f"To: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n"
            f"Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n"
            f"{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode()


def receive(sock, callid, status, method, seconds=10):
    deadline = time.monotonic() + seconds
    seen = []
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        assert peer == KSIP
        msg = data.decode("ascii")
        seen.append(msg.splitlines()[0])
        if (msg.startswith(f"SIP/2.0 {status} ") and field(msg, "Call-ID") == callid
                and field(msg, "CSeq").endswith(" " + method)):
            return msg
    raise AssertionError(f"missing {status} {method}: {seen}")


def ledger(count):
    path = Path("/cdr/consumer/cdr-ledger.json")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if path.exists():
            obj = json.loads(path.read_text())
            if len(obj["records"]) == count:
                assert obj["schema"] == "ksip.cdr-ledger" and obj["version"] == 1
                return obj["records"]
        time.sleep(.05)
    raise AssertionError(f"ledger never reached {count} records")


def probe():
    token = uuid.uuid4().hex
    callid, branch = f"cdr-{token}@lab.invalid", f"z9hG4bK-{token}"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        deadline = time.monotonic() + 20
        while True:
            sock.sendto(request("OPTIONS", callid, branch, uri="sip:health@localhost"), KSIP)
            try:
                receive(sock, callid, 200, "OPTIONS", .4)
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
        time.sleep(.5)
        invite = request("INVITE", callid, branch)
        sock.sendto(invite, KSIP)
        sock.sendto(invite, KSIP)
        response = receive(sock, callid, 200, "INVITE")
        to = field(response, "To")
        contact = re.search(r"<(sip:[^>]+)>", field(response, "Contact")).group(1)
        routes = "".join(f"Route: {v.strip()}\r\n" for v in reversed(fields(response, "Record-Route")))
        assert routes
        first = ledger(1)[0]
        assert first["kind"] == "dialog_confirmed"
        denied, denied_branch = f"denied-{token}@lab.invalid", branch + "-denied"
        sock.sendto(request("INVITE", denied, denied_branch), KSIP)
        failed = receive(sock, denied, 503, "INVITE")
        sock.sendto(request("ACK", denied, denied_branch, to=field(failed, "To")), KSIP)
        ack = request("ACK", callid, branch + "-ack", to=to, uri=contact, routes=routes)
        sock.sendto(ack, KSIP)
        sock.sendto(ack, KSIP)
        bye = request("BYE", callid, branch + "-bye", to=to, uri=contact, routes=routes, cseq=2)
        sock.sendto(bye, KSIP)
        receive(sock, callid, 200, "BYE")
        sock.sendto(bye, KSIP)
        receive(sock, callid, 200, "BYE")
        records = ledger(2)
        by_kind = {r["kind"]: r for r in records}
        assert set(by_kind) == {"dialog_confirmed", "dialog_ended"}
        ended = by_kind["dialog_ended"]
        assert ended["call_id"] == first["call_id"] and ended["event_id"] != first["event_id"]
        assert all(r["tenant_id"] == [81] * 16 and r["branch_id"] is None for r in records)
        assert ended["duration_us"] is not None
        time.sleep(.3)
        assert len(ledger(2)) == 2
    print("PASS duplicate INVITE/ACK/BYE, capacity 503, active BYE 200, two unique durable lifecycle records", flush=True)


def probe_crash():
    token = uuid.uuid4().hex
    callid, branch = f"crash-{token}@lab.invalid", f"z9hG4bK-crash-{token}"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        time.sleep(.5)
        sock.sendto(request("INVITE", callid, branch), KSIP)
        response = receive(sock, callid, 200, "INVITE")
        to = field(response, "To")
        contact = re.search(r"<(sip:[^>]+)>", field(response, "Contact")).group(1)
        routes = "".join(f"Route: {v.strip()}\r\n" for v in reversed(fields(response, "Record-Route")))
        sock.sendto(request("ACK", callid, branch + "-ack", to=to, uri=contact, routes=routes), KSIP)
        assert ledger(1)[0]["kind"] == "dialog_confirmed"
    print("PASS active dialog confirmed before simulated crash", flush=True)


if sys.argv[1] == "upstream":
    upstream()
elif sys.argv[1] == "crash":
    probe_crash()
else:
    probe()
