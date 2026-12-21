import socket

server = ("ksip", 5060)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.5)

def req(method="OPTIONS", uri="sip:health@localhost", extra="", hops="70"):
    return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-probe\r\nFrom: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\nCall-ID: lab-probe\r\nCSeq: 1 {method}\r\nMax-Forwards: {hops}\r\n{extra}Content-Length: 0\r\n\r\n").encode()

def silence(data):
    s.sendto(data, server)
    try:
        response = s.recv(65535)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected response {response[:80]!r}")

def reply(data, status):
    s.sendto(data, server)
    data = s.recv(65535)
    assert data.startswith(f"SIP/2.0 {status} ".encode()), data
    return data

silence(req("ACK", hops="0"))
silence(req(uri="sip:external@example.org"))
silence(b"malformed\r\n\r\n")
silence(req(extra="Content-Length: 1\r\n"))
r = reply(req("INVITE"), 405)
assert b"\r\nAllow: OPTIONS\r\n" in r, r
reply(req(), 200)
print("socket probes passed: ACK, nonlocal, malformed, conflicting length, 405 Allow, recovery")
