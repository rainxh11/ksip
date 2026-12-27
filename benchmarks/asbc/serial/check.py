"""Synthetic serial INVITE wire checks. run_cases(native) needs a running proxy.

Run only inside Docker --network none; all addresses are loopback fixtures.
"""
import re
import select
import socket
import subprocess
import tempfile
import time
from pathlib import Path

K = ("127.0.0.10", 5060)
C = ("127.0.0.20", 5061)
A = ("127.0.0.11", 5060)
B = ("127.0.0.12", 5060)
URI = "sip:100@sip.lab.invalid"
FORWARDED = "sip:100@pbx.lab.invalid"


def fields(message, name):
    return re.findall(r"(?im)^" + re.escape(name) + r"\s*:\s*([^\r\n]+)", message)


def field(message, name):
    values = fields(message, name)
    assert values, (name, message)
    return values[0].strip()


def branch(message):
    match = re.search(r"(?i)branch=([^;\s,]+)", field(message, "Via"))
    assert match, message
    return match.group(1)


def request(method, case, uri=URI, to="<sip:100@sip.lab.invalid>", routes="", seq=1, via=None):
    via = via or "z9hG4bK-" + case + "-" + method.lower()
    return (f"{method} {uri} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {C[0]}:{C[1]};branch={via};rport\r\n"
            f"From: <sip:caller@sip.lab.invalid>;tag=caller-{case}\r\n"
            f"To: {to}\r\nCall-ID: {case}@serial.lab.invalid\r\n"
            f"CSeq: {seq} {method}\r\nContact: <sip:caller@{C[0]}:{C[1]}>\r\n"
            f"{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode()


def response(req, code, peer, tag):
    reasons = {180: "Ringing", 200: "OK", 403: "Forbidden", 408: "Request Timeout",
               486: "Busy Here", 487: "Request Terminated", 500: "Server Internal Error",
               503: "Service Unavailable"}
    msg = req.decode()
    lines = [f"SIP/2.0 {code} {reasons[code]}"]
    for name in ("Via", "From", "To", "Call-ID", "CSeq"):
        for value in fields(msg, name):
            lines.append(f"{name}: {value}" + (f";tag={tag}" if name == "To" and ";tag=" not in value else ""))
    if code == 200 and msg.startswith("INVITE "):
        lines.extend(f"Record-Route: {v}" for v in fields(msg, "Record-Route"))
        lines.append(f"Contact: <sip:100@{peer[0]}:{peer[1]}>")
    return ("\r\n".join(lines) + "\r\nContent-Length: 0\r\n\r\n").encode()


def receive(sock, prefix, case, timeout=4):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(deadline - time.monotonic())
        try:
            data, source = sock.recvfrom(65535)
        except socket.timeout:
            break
        assert source == K, (source, data[:200])
        msg = data.decode()
        assert field(msg, "Call-ID") == f"{case}@serial.lab.invalid", msg
        if msg.startswith(prefix):
            return msg
    raise AssertionError(f"{case}: missing {prefix}")


def quiet(sock, duration=.3):
    assert not select.select([sock], [], [], duration)[0], "unexpected packet on backup"


def check_forward(msg, case):
    assert msg.startswith(f"INVITE {FORWARDED} SIP/2.0\r\n"), msg[:200]
    assert field(msg, "Call-ID") == f"{case}@serial.lab.invalid"
    assert field(msg, "CSeq") == "1 INVITE"
    assert field(msg, "Content-Length") == "0"
    assert msg.endswith("\r\n\r\n")


def run_cases(native: bool):
    if not Path("/.dockerenv").is_file() or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("run inside Linux Docker --network none")
    with socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
        for sock, addr in ((client, C), (a, A), (b, B)):
            sock.bind(addr)
        for code in (408, 500, 503, 403, 486):
            case = f"serial-{code}"
            invite = request("INVITE", case)
            client.sendto(invite, K)
            first = receive(a, "INVITE ", case)
            check_forward(first, case)
            quiet(b, .1)
            failure = response(first.encode(), code, A, "primary")
            a.sendto(failure, K)
            ack = receive(a, "ACK ", case)
            assert branch(ack) == branch(first)
            assert field(ack, "CSeq") == "1 ACK"
            if code in (403, 486):
                final = receive(client, f"SIP/2.0 {code} ", case)
                client.sendto(request("ACK", case, to=field(final, "To"), via=branch(invite.decode())), K)
                quiet(b)
            else:
                second = receive(b, "INVITE ", case)
                check_forward(second, case)
                assert branch(second) != branch(first)
                # A duplicate final must only retransmit the ACK, never start another branch.
                a.sendto(failure, K)
                duplicate_ack = receive(a, "ACK ", case)
                assert branch(duplicate_ack) == branch(first)
                quiet(b, .15)
                b.sendto(response(second.encode(), 200, B, "winner"), K)
                final = receive(client, "SIP/2.0 200 ", case)
                assert field(final, "CSeq") == "1 INVITE"
                a.sendto(failure, K)
                late_ack = receive(a, "ACK ", case)
                assert branch(late_ack) == branch(first)
                quiet(b, .1)
                to = field(final, "To")
                routes = "".join(f"Route: {v}\r\n" for v in reversed(fields(final, "Record-Route")))
                contact = re.search(r"<(sip:[^>]+)>", field(final, "Contact"))
                assert contact
                uri = contact.group(1)
                client.sendto(request("ACK", case, uri, to, routes), K)
                ack_b = receive(b, "ACK ", case)
                assert field(ack_b, "To") == to
                client.sendto(request("BYE", case, uri, to, routes, 2), K)
                bye = receive(b, "BYE ", case)
                assert field(bye, "CSeq") == "2 BYE"
                b.sendto(response(bye.encode(), 200, B, "winner"), K)
                result = receive(client, "SIP/2.0 200 ", case)
                assert field(result, "CSeq") == "2 BYE"
            print(f"PASS {'native' if native else 'kamailio'} {case}", flush=True)

        case = "serial-backup-failure"
        invite = request("INVITE", case)
        client.sendto(invite, K)
        first = receive(a, "INVITE ", case)
        check_forward(first, case)
        a.sendto(response(first.encode(), 503, A, "primary"), K)
        assert branch(receive(a, "ACK ", case)) == branch(first)
        second = receive(b, "INVITE ", case)
        check_forward(second, case)
        assert branch(first) != branch(second)
        b.sendto(response(second.encode(), 486, B, "backup"), K)
        assert branch(receive(b, "ACK ", case)) == branch(second)
        final = receive(client, "SIP/2.0 486 ", case)
        client.sendto(request("ACK", case, to=field(final, "To"), via=branch(invite.decode())), K)
        quiet(b)
        print(f"PASS {'native' if native else 'kamailio'} {case}", flush=True)

        case = "serial-cancel"
        invite = request("INVITE", case)
        client.sendto(invite, K)
        first = receive(a, "INVITE ", case)
        check_forward(first, case)
        a.sendto(response(first.encode(), 180, A, "primary"), K)
        receive(client, "SIP/2.0 180 ", case)
        client.sendto(request("CANCEL", case, via=branch(invite.decode())), K)
        cancel = receive(a, "CANCEL ", case)
        assert branch(cancel) == branch(first)
        a.sendto(response(cancel.encode(), 200, A, "primary"), K)
        a.sendto(response(first.encode(), 487, A, "primary"), K)
        ack = receive(a, "ACK ", case)
        assert branch(ack) == branch(first)
        cancel_ok = receive(client, "SIP/2.0 200 ", case)
        assert field(cancel_ok, "CSeq") == "1 CANCEL"
        final = receive(client, "SIP/2.0 487 ", case)
        client.sendto(request("ACK", case, to=field(final, "To"), via=branch(invite.decode())), K)
        quiet(b)
        print(f"PASS {'native' if native else 'kamailio'} {case}", flush=True)


def main():
    config = Path(__file__).with_name("kamailio.cfg")
    with tempfile.TemporaryFile(mode="w+") as log:
        syntax = subprocess.run(["kamailio", "-c", "-f", str(config)], stdout=log, stderr=subprocess.STDOUT)
        if syntax.returncode:
            log.seek(0)
            raise RuntimeError(log.read())
        proc = subprocess.Popen(["kamailio", "-DD", "-E", "-m", "32", "-M", "8", "-f", str(config)],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            time.sleep(.5)
            if proc.poll() is not None:
                log.seek(0)
                raise RuntimeError(log.read())
            run_cases(False)
            # Unlike a received 408, TM's own timeout must not select B.
            with socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket(type=socket.SOCK_DGRAM) as b:
                for sock, addr in ((client, C), (a, A), (b, B)):
                    sock.bind(addr)
                case = "serial-local-timeout"
                client.sendto(request("INVITE", case), K)
                check_forward(receive(a, "INVITE ", case), case)
                receive(client, "SIP/2.0 408 ", case, timeout=6)
                quiet(b)
                print("PASS kamailio serial-local-timeout", flush=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if proc.returncode not in (0, -15):
                log.seek(0)
                print(log.read(), flush=True)


if __name__ == "__main__":
    main()
