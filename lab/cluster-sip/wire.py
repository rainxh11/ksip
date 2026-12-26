"""Real UDP clients for the cluster lab. Keep secrets and SIP packets off stdout."""
import hashlib
import re
import secrets
import select
import socket
from urllib.request import parse_http_list, parse_keqv_list


DOMAIN = "sip.lab.invalid"
INGRESS = ("127.0.0.1", 15060)
OWNER = ("127.0.0.1", 15061)


def addr(peer):
    return f"{peer[0]}:{peer[1]}"


def token():
    return secrets.token_hex(12)


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def values(message, name):
    headers = message.split("\r\n\r\n", 1)[0]
    return re.findall(rf"(?im)^{re.escape(name)}:[ \t]*([^\r\n]+)", headers)


def field(message, name):
    matches = values(message, name)
    assert len(matches) == 1, f"missing or ambiguous {name}"
    return matches[0]


def encode(lines):
    return ("\r\n".join(lines + ["Content-Length: 0", "", ""])).encode("ascii")


class Endpoint:
    def __init__(self, stack, user):
        self.user = user
        self.password = token()
        self.sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.sock.bind(("127.0.0.1", 0))
        self.aor = f"sip:{user}@{DOMAIN}"
        self.contact = f"sip:{user}@{addr(self.sock.getsockname())}"
        self.registration = token()
        self.seq = 0

    def ha1(self):
        return digest(f"{self.user}:{DOMAIN}:{self.password}")

    def credentials(self):
        return f"{self.user}:{DOMAIN}:{self.ha1()}\n"

    def send(self, server, method, uri, to, call, seq, extra=(), branch=None):
        branch = branch or f"z9hG4bK-{token()}"
        via = f"SIP/2.0/UDP {addr(self.sock.getsockname())};branch={branch};rport"
        self.sock.sendto(encode([
            f"{method} {uri} SIP/2.0", f"Via: {via}", f"From: <{self.aor}>;tag={call}",
            f"To: {to}", f"Call-ID: {call}", f"CSeq: {seq} {method}", "Max-Forwards: 70",
            f"Contact: <{self.contact}>", *extra,
        ]), server)
        return branch

    def receive(self, peer, call, cseq, timeout=3):
        self.sock.settimeout(timeout)
        raw, source = self.sock.recvfrom(65535)
        assert source == peer, "wrong SIP hop"
        msg = raw.decode("ascii")
        assert field(msg, "Call-ID") == call, "wrong Call-ID"
        assert field(msg, "CSeq") == cseq, "wrong CSeq"
        return msg

    def register(self, server, expires=60, expected=200, challenge_timeout=3):
        uri = f"sip:{DOMAIN}"

        def exchange(extra, timeout=3):
            self.seq += 1
            branch = self.send(server, "REGISTER", uri, f"<{self.aor}>", self.registration,
                               self.seq, [f"Expires: {expires}", *extra])
            packet = self.receive(server, self.registration, f"{self.seq} REGISTER", timeout)
            assert f"branch={branch}" in field(packet, "Via"), "mismatched REGISTER branch"
            return packet

        challenge = exchange([], challenge_timeout)
        assert challenge.startswith("SIP/2.0 401 "), "expected REGISTER challenge"
        auth = field(challenge, "WWW-Authenticate")
        assert auth.startswith("Digest ")
        fields = parse_keqv_list(parse_http_list(auth[7:]))
        assert fields["realm"] == DOMAIN and fields["algorithm"].upper() == "SHA-256"
        assert "auth" in fields["qop"].split(",")
        nonce = fields["nonce"]
        cnonce = token()
        response = digest(f"{self.ha1()}:{nonce}:00000001:{cnonce}:auth:{digest('REGISTER:' + uri)}")
        proof = (f'Authorization: Digest username="{self.user}", realm="{DOMAIN}", '
                 f'nonce="{nonce}", uri="{uri}", response="{response}", algorithm=SHA-256, '
                 f'qop=auth, nc=00000001, cnonce="{cnonce}"')
        if "opaque" in fields:
            proof += f', opaque="{fields["opaque"]}"'
        result = exchange([proof])
        assert result.startswith(f"SIP/2.0 {expected} "), "unexpected REGISTER result"
        if expected == 200:
            assert (self.contact in "".join(values(result, "Contact"))) == bool(expires)

    def answer(self, server, request, status, tag):
        to = field(request, "To")
        if ";tag=" not in to:
            to += f";tag={tag}"
        self.sock.sendto(encode([
            f"SIP/2.0 {status}", *[f"Via: {v}" for v in values(request, "Via")],
            *[f"Record-Route: {r}" for r in values(request, "Record-Route")],
            f"From: {field(request, 'From')}", f"To: {to}",
            f"Call-ID: {field(request, 'Call-ID')}", f"CSeq: {field(request, 'CSeq')}",
            f"Contact: <{self.contact}>",
        ]), server)


def quiet(*endpoints, seconds=0.35):
    ready, _, _ = select.select([p.sock for p in endpoints], [], [], seconds)
    assert not ready, "unexpected delivery to an inactive endpoint"


def wait_for_abort(caller, callee, *, cancel_wait=False, before_final=None):
    call = token()
    to = f"<{callee.aor}>"
    branch = caller.send(INGRESS, "INVITE", callee.aor, to, call, 1)
    assert caller.receive(INGRESS, call, "1 INVITE").startswith("SIP/2.0 100 ")
    ringing = caller.receive(INGRESS, call, "1 INVITE")
    assert ringing.startswith("SIP/2.0 180 ") and ";tag=" in field(ringing, "To")
    if cancel_wait:
        caller.send(INGRESS, "CANCEL", callee.aor, to, call, 1, branch=branch)
        assert caller.receive(INGRESS, call, "1 CANCEL").startswith("SIP/2.0 200 ")
    if before_final:
        before_final()
    final = caller.receive(INGRESS, call, "1 INVITE", timeout=4)
    assert final.startswith(f"SIP/2.0 {487 if cancel_wait else 480} "), "wrong wait final"
    assert field(final, "To") == field(ringing, "To"), "changed local transaction tag"
    caller.send(INGRESS, "ACK", callee.aor, field(final, "To"), call, 1, branch=branch)
    quiet(caller, callee, seconds=0.65)


def wait_quota(caller, callee):
    active = []
    to = f"<{callee.aor}>"
    for index in range(9):
        call = token()
        branch = caller.send(INGRESS, "INVITE", callee.aor, to, call, 1)
        assert caller.receive(INGRESS, call, "1 INVITE").startswith("SIP/2.0 100 ")
        result = caller.receive(INGRESS, call, "1 INVITE")
        if index < 8:
            assert result.startswith("SIP/2.0 180 "), "premature wait rejection"
            active.append((call, branch, field(result, "To")))
        else:
            assert result.startswith("SIP/2.0 480 "), "wait quota exceeded"
            caller.send(INGRESS, "ACK", callee.aor, field(result, "To"), call, 1, branch=branch)
    for call, branch, tagged in active:
        caller.send(INGRESS, "CANCEL", callee.aor, to, call, 1, branch=branch)
        assert caller.receive(INGRESS, call, "1 CANCEL").startswith("SIP/2.0 200 ")
        final = caller.receive(INGRESS, call, "1 INVITE")
        assert final.startswith("SIP/2.0 487 ") and field(final, "To") == tagged
        caller.send(INGRESS, "ACK", callee.aor, tagged, call, 1, branch=branch)
    quiet(caller, callee, seconds=0.6)
    wait_for_abort(caller, callee, cancel_wait=True)


def invite(caller, callee, *, egress, denied=(), stale=(), before_ack=None, parked=None):
    call = token()
    branch = caller.send(INGRESS, "INVITE", callee.aor, f"<{callee.aor}>", call, 1)
    first = caller.receive(INGRESS, call, "1 INVITE")
    assert f"branch={branch}" in field(first, "Via")
    if denied:
        if first.startswith("SIP/2.0 100 "):
            first = caller.receive(INGRESS, call, "1 INVITE")
        assert first.split()[1] in {str(n) for n in denied}, "missing explicit call denial"
        quiet(callee, *stale)
        return
    assert first.startswith("SIP/2.0 100 "), "missing INVITE admission"
    if parked:
        waiting = caller.receive(INGRESS, call, "1 INVITE")
        assert waiting.startswith("SIP/2.0 180 ") and ";tag=" in field(waiting, "To")
        caller.send(INGRESS, "INVITE", callee.aor, f"<{callee.aor}>", call, 1, branch=branch)
        assert caller.receive(INGRESS, call, "1 INVITE") == waiting, "wait retransmit changed"
        quiet(callee, seconds=0.1)
        parked()
    request = callee.receive(egress, call, "1 INVITE")
    assert request.startswith(f"INVITE {callee.contact} SIP/2.0\r\n"), "wrong registered target"
    hops = [INGRESS, OWNER] if egress == OWNER else [INGRESS]
    assert len(values(request, "Via")) == len(hops) + 1
    assert field(request, "Max-Forwards") == str(70 - len(hops))
    assert values(request, "Record-Route") == [f"<sip:{addr(h)};lr>" for h in reversed(hops)]
    assert f"branch={branch}" in values(request, "Via")[-1]
    tag = token()
    for status in ("180 Ringing", "200 OK"):
        callee.answer(egress, request, status, tag)
        reply = caller.receive(INGRESS, call, "1 INVITE")
        assert reply.startswith(f"SIP/2.0 {status}"), "unexpected INVITE progress"
        assert f"branch={branch}" in field(reply, "Via")
        assert field(reply, "To").endswith(f";tag={tag}")
    assert field(reply, "Contact") == f"<{callee.contact}>"
    routes = list(reversed(values(reply, "Record-Route")))
    assert routes == [f"<sip:{addr(h)};lr>" for h in hops], "wrong dialog route set"
    if before_ack:
        before_ack()
    for method, number in (("ACK", 1), ("BYE", 2)):
        caller.send(INGRESS, method, callee.contact, field(reply, "To"), call, number,
                    [f"Route: {r}" for r in routes])
        packet = callee.receive(egress, call, f"{number} {method}")
        assert packet.startswith(f"{method} {callee.contact} SIP/2.0\r\n")
        assert field(packet, "To").endswith(f";tag={tag}")
        assert not values(packet, "Route"), "unexpected residual Route"
    callee.answer(egress, packet, "200 OK", tag)
    assert caller.receive(INGRESS, call, "2 BYE").startswith("SIP/2.0 200 ")
    quiet(callee, *stale)


def cancel(caller, callee):
    call, tag = token(), token()
    to = f"<{callee.aor}>"
    branch = caller.send(INGRESS, "INVITE", callee.aor, to, call, 1)
    assert caller.receive(INGRESS, call, "1 INVITE").startswith("SIP/2.0 100 ")
    request = callee.receive(OWNER, call, "1 INVITE")
    callee.answer(OWNER, request, "180 Ringing", tag)
    assert caller.receive(INGRESS, call, "1 INVITE").startswith("SIP/2.0 180 ")
    caller.send(INGRESS, "CANCEL", callee.aor, to, call, 1, branch=branch)
    assert caller.receive(INGRESS, call, "1 CANCEL").startswith("SIP/2.0 200 ")
    downstream = callee.receive(OWNER, call, "1 CANCEL")
    assert downstream.startswith(f"CANCEL {callee.contact} SIP/2.0\r\n")
    assert values(request, "Via")[0] == field(downstream, "Via")
    callee.answer(OWNER, downstream, "200 OK", tag)
    callee.answer(OWNER, request, "487 Request Terminated", tag)
    ack = callee.receive(OWNER, call, "1 ACK")
    assert ack.startswith(f"ACK {callee.contact} SIP/2.0\r\n")
    assert field(ack, "Via") == field(downstream, "Via")
    final = caller.receive(INGRESS, call, "1 INVITE")
    assert final.startswith("SIP/2.0 487 ")
    caller.send(INGRESS, "ACK", callee.aor, field(final, "To"), call, 1, branch=branch)
    quiet(caller, callee, seconds=0.75)
