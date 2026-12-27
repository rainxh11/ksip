"""Exercise two real KSIP processes with a synthetic SIP peer and HTTPS."""
import re
import socket
import sys
from time import monotonic
from uuid import uuid4

sys.path.insert(0, "/sip")
import check_call as sip

sip.CALLER = "172.29.77.30"
blue, green = "172.29.77.21", "172.29.77.22"
first, second = "172.29.77.10", "172.29.77.14"


def send(node, domain, user):
    sip.ROUTER = (node, 5060)
    sip.DOMAIN = domain
    key = uuid4().hex + "@" + domain
    sip.request(caller, user, key, "INVITE")
    return key


def expect_relay(node, domain):
    key = send(node, domain, 104)
    data, peer = upstream.recvfrom(65535)
    assert peer == (node, 5060) and key.encode() in data
    assert data.startswith(b"INVITE sip:104@"), data[:20]
    finish(node, domain, key, data, peer)


def finish(node, domain, key, data, peer):
    # Complete the negative branch and both ACKs, with the proxy's Via chain.
    headers = [line for line in data.split(b"\r\n")
               if line.lower().startswith((b"via:", b"from:", b"to:", b"call-id:", b"cseq:"))]
    headers = [line + b";tag=test-sink" if line.lower().startswith(b"to:") else line for line in headers]
    upstream.sendto(b"SIP/2.0 486 Busy Here\r\n" + b"\r\n".join(headers)
                    + b"\r\nContent-Length: 0\r\n\r\n", peer)
    ack, source = upstream.recvfrom(65535)
    assert source == peer and ack.startswith(b"ACK ") and key.encode() in ack
    expect_reply(node, domain, {key}, 104, {486})


def expect_reply(node, domain, pending, user, valid):
    deadline = monotonic() + 2
    while pending:
        assert monotonic() < deadline
        data, peer = caller.recvfrom(65535)
        code = int(data.split()[1])
        if code < 200:
            continue
        key = re.search(rb"(?im)^call-id: *([^\r\n]+)", data).group(1).decode()
        assert peer == (node, 5060) and key in pending and code in valid, (peer, code)
        tag = re.search(rb"(?im)^to:.*?(;tag=[^;\s]+)", data).group(1).decode()
        pending.remove(key)
        sip.ROUTER = (node, 5060)
        sip.DOMAIN = domain
        sip.request(caller, user, key, "ACK", tag)


with socket.socket(type=socket.SOCK_DGRAM) as caller, socket.socket(type=socket.SOCK_DGRAM) as upstream:
    caller.bind((sip.CALLER, 5061))
    upstream.bind((sip.CALLER, 5070))
    caller.settimeout(2)
    upstream.settimeout(2)
    mode = sys.argv[1]
    before = sip.counts(second)
    if mode == "pressure":
        original = sip.counts(first)
        for user in (150, 152):
            key = send(blue, "a.invalid", user)
            expect_reply(blue, "a.invalid", {key}, user, {500, 503})
        assert sip.counts(first)["requests"] == original["requests"]
        assert sip.counts(second)["requests"] == before["requests"]
        print("PASS CPU and resource exhaustion denied without external requests")
        expect_relay(blue, "a.invalid")
        expect_relay(green, "b.invalid")
        original = sip.counts(first)
        pending = {send(blue, "a.invalid", 106) for _ in range(12)}
        sip.wait_for(lambda: sip.counts(first)["slow"] >= original["slow"] + 2, .3)
        # Verify B reaches the upstream before A's slow pool times out.
        started = monotonic()
        key = send(green, "b.invalid", 104)
        data, peer = upstream.recvfrom(65535)
        assert peer == (green, 5060) and key.encode() in data and data.startswith(b"INVITE ")
        assert monotonic() - started < .3
        expect_reply(blue, "a.invalid", pending, 106, {500, 503})
        finish(green, "b.invalid", key, data, peer)
        assert sip.counts(second)["requests"] == before["requests"] + 2
        assert sip.counts(first)["slow"] == original["slow"] + 2
        expect_relay(blue, "a.invalid")
        print("PASS 12 competing jobs, two occupied connections, independent authenticated relay")
    elif mode in ("stale", "untrusted"):
        key = send(green, "a.invalid", 104)
        expect_reply(green, "a.invalid", {key}, 104, {503})
        assert sip.counts(second)["requests"] == before["requests"] + int(mode == "stale")
        upstream.settimeout(.15)
        try:
            upstream.recv(65535)
        except socket.timeout:
            pass
        else:
            raise AssertionError("unexpected relay")
        expect_relay(blue, "a.invalid")
        print("PASS", mode, "credential denied, original deployment still routes")
    else:
        assert mode in ("canary", "promoted")
        if mode == "canary":
            expect_relay(blue, "a.invalid")
        expect_relay(green, "a.invalid")
        assert sip.counts(second)["requests"] == before["requests"] + 1
        print("PASS", mode, "authenticated INVITE, 486 and ACK")
