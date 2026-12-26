"""Synthetic SIP endpoints for the opt-in standalone maintenance lab."""
import re
import socket
import sys
import time
import uuid

KSIP = ("172.29.97.10", 5060)
SOURCE = ("172.29.97.20", 5061)


def fields(message, name):
    return re.findall(rf"(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)", message)


def field(message, name):
    values = fields(message, name)
    assert values, f"missing {name}"
    return values[0].strip()


def upstream():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("172.29.97.11", 5060))
        sock.settimeout(60)
        calls = set()
        pending = {}
        while True:
            data, peer = sock.recvfrom(65535)
            msg = data.decode("ascii")
            method = msg.split(" ", 1)[0]
            if method not in ("INVITE", "ACK", "BYE", "CANCEL"):
                continue
            calls.add(field(msg, "Call-ID"))
            assert len(calls) <= 2, "new call reached upstream during maintenance"
            if method == "ACK":
                continue
            is_pending = method == "INVITE" and msg.startswith("INVITE sip:101@")
            if is_pending:
                pending[field(msg, "Call-ID")] = msg
            to = field(msg, "To")
            if method == "INVITE" and ";tag=" not in to:
                to += ";tag=maintenance-uas"
            headers = "".join(f"Via: {v}\r\n" for v in fields(msg, "Via"))
            headers += f"From: {field(msg, 'From')}\r\nTo: {to}\r\n"
            headers += f"Call-ID: {field(msg, 'Call-ID')}\r\nCSeq: {field(msg, 'CSeq')}\r\n"
            headers += "".join(f"Record-Route: {v}\r\n" for v in fields(msg, "Record-Route"))
            if method == "INVITE":
                headers += "Contact: <sip:100@172.29.97.11:5060>\r\n"
            status = "180 Ringing" if is_pending else "200 OK"
            sock.sendto((f"SIP/2.0 {status}\r\n" + headers + "Content-Length: 0\r\n\r\n").encode(), peer)
            if method == "CANCEL":
                original = pending[field(msg, "Call-ID")]
                final_headers = "".join(f"Via: {v}\r\n" for v in fields(original, "Via"))
                final_headers += f"From: {field(original, 'From')}\r\nTo: {field(original, 'To')};tag=held\r\n"
                final_headers += f"Call-ID: {field(original, 'Call-ID')}\r\nCSeq: {field(original, 'CSeq')}\r\n"
                sock.sendto(("SIP/2.0 487 Request Terminated\r\n" + final_headers + "Content-Length: 0\r\n\r\n").encode(), peer)


def request(method, callid, branch, to="<sip:100@sip.lab.invalid>",
            uri="sip:100@sip.lab.invalid", routes="", cseq=1):
    return (f"{method} {uri} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n"
            "From: <sip:caller@sip.lab.invalid>;tag=maintenance-caller\r\n"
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


def probe():
    token = uuid.uuid4().hex
    callid, branch = f"maintenance-{token}@lab.invalid", f"z9hG4bK-{token}"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        deadline = time.monotonic() + 15
        while True:
            sock.sendto(request("OPTIONS", callid, branch, uri="sip:health@localhost"), KSIP)
            try:
                receive(sock, callid, 200, "OPTIONS", .3)
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
        invite = request("INVITE", callid, branch)
        sock.sendto(invite, KSIP)
        response = receive(sock, callid, 200, "INVITE")
        to = field(response, "To")
        contact = re.search(r"<(sip:[^>]+)>", field(response, "Contact")).group(1)
        routes = "".join(f"Route: {v.strip()}\r\n" for v in reversed(fields(response, "Record-Route")))
        assert routes
        ack = request("ACK", callid, branch + "-ack", to=to, uri=contact, routes=routes)
        sock.sendto(ack, KSIP)
        held, held_branch = f"held-{token}@lab.invalid", branch + "-held"
        held_uri = "sip:101@sip.lab.invalid"
        sock.sendto(request("INVITE", held, held_branch, uri=held_uri), KSIP)
        receive(sock, held, 180, "INVITE")
        print("CALL READY", flush=True)
        deadline = time.monotonic() + 10
        while True:
            sock.sendto(request("OPTIONS", callid, branch + "-health", uri="sip:health@localhost"), KSIP)
            try:
                receive(sock, callid, 503, "OPTIONS", .2)
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
        sock.sendto(invite, KSIP)
        receive(sock, callid, 200, "INVITE")
        denied = f"denied-{token}@lab.invalid"
        sock.sendto(request("INVITE", denied, branch + "-denied"), KSIP)
        receive(sock, denied, 503, "INVITE")
        sock.sendto(request("CANCEL", held, held_branch, uri=held_uri), KSIP)
        receive(sock, held, 200, "CANCEL")
        cancelled = receive(sock, held, 487, "INVITE")
        sock.sendto(request("ACK", held, held_branch, to=field(cancelled, "To"), uri=held_uri), KSIP)
        bye = request("BYE", callid, branch + "-bye", to=to, uri=contact, routes=routes, cseq=2)
        sock.sendto(bye, KSIP)
        receive(sock, callid, 200, "BYE")
    print("PASS readiness 503, INVITE retransmission 200, new INVITE 503, CANCEL/487/ACK, established BYE 200", flush=True)


def intruder():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("172.29.97.21", 5061))
        sock.settimeout(.6)
        sock.sendto(request("INVITE", "intruder@lab.invalid", "z9hG4bK-intruder"), KSIP)
        try:
            sock.recvfrom(65535)
        except TimeoutError:
            print("PASS untrusted initial request received no response", flush=True)
            return
        raise AssertionError("untrusted request received a drain response")


if __name__ == "__main__":
    if sys.argv[1] == "upstream":
        upstream()
    elif sys.argv[1] == "intruder":
        intruder()
    else:
        probe()
