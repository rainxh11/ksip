"""Loopback-only real KSIP access-profile control-plane wire test.

Run only in the network-none Docker invocation documented in lab/access-server.
All credentials are generated at runtime and never printed.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HOST = "127.0.0.1"
PBX_PORT = 5090
def synthetic_token():
    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    # The synthetic introspection fixture attests the exact token; this is not
    # a signed JWT and is never accepted outside the isolated test.
    return ".".join((encode(b'{"alg":"RS256","typ":"JWT"}'), encode(b'{"sub":"alice"}'), encode(secrets.token_bytes(32))))


TOKEN = synthetic_token()
BAD_TOKEN = synthetic_token()
PASSWORD = secrets.token_hex(24)
BASIC = base64.b64encode(secrets.token_bytes(24)).decode()
PUSH_SECRET = secrets.token_hex(32)
PUSH_TOKEN = secrets.token_hex(24)
PASSED = []


def check(name):
    PASSED.append(name)
    print("PASS", name, flush=True)


def exact(sock, size):
    out = b""
    while len(out) < size:
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise AssertionError("websocket closed")
        out += chunk
    return out


class Ws:
    def __init__(self, port):
        self.sock = socket.create_connection((HOST, port), timeout=4)
        self.sock.settimeout(4)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET /ws HTTP/1.1\r\nHost: {HOST}:{port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
                           "Sec-WebSocket-Protocol: sip\r\n\r\n").encode())
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            header += exact(self.sock, 1)
            assert len(header) < 8192
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        assert header.startswith(b"HTTP/1.1 101 ")
        accept_headers = [line.split(b":", 1)[1].strip() for line in bytes(header).split(b"\r\n") if line.lower().startswith(b"sec-websocket-accept:")]
        assert accept_headers == [accept]
        assert b"sec-websocket-protocol: sip" in bytes(header).lower()

    def send(self, text):
        data = text.encode()
        assert len(data) <= 65535
        mask = os.urandom(4)
        head = bytes((0x81, 0x80 | len(data))) if len(data) < 126 else bytes((0x81, 0xfe)) + struct.pack("!H", len(data))
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        first, second = exact(self.sock, 2)
        assert first == 0x81 and not second & 0x80
        size = second & 127
        if size == 126:
            size = struct.unpack("!H", exact(self.sock, 2))[0]
        elif size == 127:
            size = struct.unpack("!Q", exact(self.sock, 8))[0]
        assert size <= 65535
        return exact(self.sock, size).decode()

    def close(self):
        self.sock.close()


def request(method, seq, token=TOKEN, target="sip:local.sip", call_id=None):
    call_id = call_id or secrets.token_hex(8)
    to = "m-alice" if method == "REGISTER" else target.removeprefix("sip:").split("@", 1)[0]
    contact = "Contact: <sip:m-alice@browser.invalid;transport=ws>;expires=60\r\n" if method == "REGISTER" else "Contact: <sip:m-alice@browser.invalid;transport=ws>\r\n" if method == "INVITE" else ""
    return (f"{method} {target} SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
            f"From: <sip:m-alice@local.sip>;tag=client\r\nTo: <sip:{to}@local.sip>\r\n"
            f"Call-ID: {call_id}@lab.invalid\r\nCSeq: {seq} {method}\r\nMax-Forwards: 70\r\n"
            f"{contact}X-authorization-jwt: {token}\r\nContent-Length: 0\r\n\r\n")


def fields(text, key):
    return [line.split(":", 1)[1].strip() for line in text.split("\r\n")[1:] if ":" in line and line.split(":", 1)[0].lower() == key.lower()]


def pbx_reply(message, code, extras="", body=""):
    reason = {180: "Ringing", 200: "OK", 202: "Accepted", 401: "Unauthorized", 488: "Not Acceptable Here"}.get(code, "Response")
    out = f"SIP/2.0 {code} {reason}\r\n"
    for name in ("Via", "From", "To", "Call-ID", "CSeq"):
        values = fields(message, name)
        assert values, "missing transaction field"
        for value in values:
            if name == "To" and ";tag=" not in value:
                value += ";tag=pbx"
            out += f"{name}: {value}\r\n"
    return (out + extras + f"Content-Length: {len(body.encode())}\r\n\r\n" + body).encode()


class Introspection(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []
    def do_POST(self):
        assert self.path == "/introspect"
        assert self.headers.get("Authorization") == "Basic " + BASIC
        n = int(self.headers.get("Content-Length", "0"))
        assert 0 < n <= 4096
        body = parse_qs(self.rfile.read(n).decode())
        good = body.get("token") == [TOKEN]
        self.seen.append(good)
        data = json.dumps({"active": good, "sub": "alice", "name": "alice", "tenant_code": "blue", "exp": int(time.time()) + 300, "iss": "https://issuer.invalid", "aud": "ksip"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


class PushGateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    error = None
    events = []
    events_lock = threading.Lock()

    def log_message(self, *_):
        pass

    def handle_request(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            assert 0 < size <= 4096
            raw = self.rfile.read(size)
            timestamp = self.headers["X-Ksip-Timestamp"]
            nonce = self.headers["X-Ksip-Nonce"]
            signed = f"{timestamp}\n{nonce}\n{self.command}\n{self.path}\n".encode() + raw
            expected = hmac.new(PUSH_SECRET.encode(), signed, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(expected, self.headers["X-Ksip-Signature"])
            assert self.path in ("/internal/v1/push-bindings", "/internal/v1/push-bindings/refresh", "/internal/v1/push-bindings/remove")
            assert b"park.invalid" not in raw, "static contact reached the push gateway"
            payload = json.loads(raw)
            # Retain only bounded, non-secret fields for the synthetic assertions.
            event = (self.command, self.path, payload.get("tenant"), payload.get("aor"), payload.get("device_id"))
            with self.events_lock:
                self.events.append(event)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        except BaseException as exc:
            PushGateway.error = exc
            raise

    do_POST = handle_request
    do_PUT = handle_request


def push_events():
    with PushGateway.events_lock:
        return list(PushGateway.events)


def wait_push_events(count):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        events = push_events()
        if len(events) >= count:
            return events
        time.sleep(0.01)
    raise AssertionError("synthetic push publication timed out")


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def no_pbx(pbx):
    pbx.settimeout(0.4)
    try:
        pbx.recvfrom(65535)
        raise AssertionError("unexpected PBX traffic")
    except socket.timeout:
        pass
    finally:
        pbx.settimeout(4)


def self_checks():
    return Introspection.seen


def recv_register(pbx):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        pbx.settimeout(max(0.05, deadline - time.monotonic()))
        raw, peer = pbx.recvfrom(65535)
        if raw.startswith(b"REGISTER "):
            pbx.settimeout(4)
            return raw, peer
        assert raw.startswith(b"INVITE "), "unexpected concurrent PBX traffic"
    raise AssertionError("no upstream REGISTER")


def register(ws, pbx, seq, *, call_id=None, mobile=None, invalid_reply=False, static_only=False, reject_final=False):
    wire = request("REGISTER", seq, call_id=call_id)
    if mobile:
        contact = "Contact: <sip:m-alice@browser.invalid;transport=ws"
        if mobile == "full":
            contact += f";pn-provider=fcm;pn-prid={PUSH_TOKEN};pn-param=synthetic"
        contact += '>;+sip.instance="<urn:uuid:synthetic-device>";expires=60\r\n'
        wire = wire.replace("Contact: <sip:m-alice@browser.invalid;transport=ws>;expires=60\r\n", contact)
    ws.send(wire)
    try:
        raw, peer = recv_register(pbx)
    except socket.timeout:
        ws.sock.settimeout(0.2)
        try:
            print("registration response status:", ws.recv().split("\r\n", 1)[0], "introspection checks:", self_checks(), flush=True)
        except socket.timeout:
            print("registration response: none", flush=True)
        finally:
            ws.sock.settimeout(4)
        raise
    first = raw.decode()
    assert first.startswith("REGISTER ") and TOKEN not in first and PASSWORD not in first
    assert not fields(first, "Authorization") and not fields(first, "X-authorization-jwt")
    assert "m-alice.blue" in first
    pbx.sendto(pbx_reply(first, 401, 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n'), peer)
    raw, peer2 = recv_register(pbx)
    retry = raw.decode()
    assert peer2 == peer and fields(retry, "Authorization") and TOKEN not in retry and PASSWORD not in retry
    assert fields(first, "CSeq") != fields(retry, "CSeq")
    contact = fields(retry, "Contact")
    assert len(contact) == 1
    # The matching dynamic Contact expires sooner than the global 60 seconds.
    upstream_contact = "<sip:invalid@wrong.invalid>;expires=59" if invalid_reply else contact[0].replace("expires=60", "expires=59")
    static_contact = f"<sip:m-alice.blue@park.invalid:{peer[1]}>"
    extra = "Expires: 60\r\n"
    if not static_only:
        extra += f"Contact: {upstream_contact}\r\n"
    if mobile or static_only:
        extra += f"Contact: {static_contact}\r\n"
    pbx.sendto(pbx_reply(retry, 403 if reject_final else 200, "" if reject_final else extra), peer)
    for _ in range(8):
        result = ws.recv()
        if fields(result, "CSeq") == [f"{seq} REGISTER"]:
            break
        assert result.startswith("SIP/2.0 100 ") and fields(result, "CSeq")[0].endswith(" INVITE")
    else:
        raise AssertionError("no registration final response")
    expected = "SIP/2.0 403 " if reject_final else "SIP/2.0 502 " if invalid_reply or static_only else "SIP/2.0 200 "
    status = result.split(" ", 2)[1] if result.startswith("SIP/2.0 ") else "invalid"
    assert result.startswith(expected), f"unexpected registration status code {status if status.isdigit() else 'invalid'}"
    if not invalid_reply and not static_only and not reject_final:
        assert "browser.invalid" in result
    # The PBX's static parking contact must never be returned as the device contact.
    assert "park.invalid" not in result
    if static_only:
        assert not fields(result, "Contact"), "failed registration returned a contact"
    assert all(secret not in result for secret in (TOKEN, PASSWORD, PUSH_TOKEN)) and not fields(result, "Authorization")
    return (int(fields(first, "CSeq")[0].split()[0]), int(fields(retry, "CSeq")[0].split()[0]))


def dialog_request(method, seq, reply, call_id, body=""):
    contact = fields(reply, "Contact")
    route = fields(reply, "Record-Route")
    assert len(contact) == 1 and len(route) == 1
    target = contact[0].split("<", 1)[1].split(">", 1)[0]
    from_field, to_field = fields(reply, "From"), fields(reply, "To")
    assert len(from_field) == 1 and len(to_field) == 1 and ";tag=" in to_field[0]
    return (f"{method} {target} SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
            f"From: {from_field[0]}\r\nTo: {to_field[0]}\r\nCall-ID: {call_id}\r\n"
            f"CSeq: {seq} {method}\r\nMax-Forwards: 70\r\nRoute: {route[0]}\r\n"
            + ("Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nContent-Type: application/sdp\r\n" if method == "INVITE" else "")
            + f"Content-Length: {len(body.encode())}\r\n\r\n{body}")


def receive_final(ws):
    for _ in range(8):
        value = ws.recv()
        if value.startswith("SIP/2.0 200 "):
            return value
        if not value.startswith("SIP/2.0 1"):
            code = value[8:11] if value.startswith("SIP/2.0 ") else ""
            raise AssertionError(f"unexpected call response {code if code.isdigit() else 'non-status'}")
    raise AssertionError("no final response")


def call(ws, pbx, label="allowed INVITE, 2xx ACK and BYE across WS and UDP", hold=False, registration_call_id=None, crossed=None):
    assert crossed in (None, "pbx-first", "ws-first")
    call_id = secrets.token_hex(8) + "@lab.invalid"
    invite = request("INVITE", 3, target="sip:100@local.sip", call_id=call_id.removesuffix("@lab.invalid"))
    offer = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=synthetic\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n"
    invite = invite.replace("Content-Length: 0\r\n\r\n", f"Content-Type: application/sdp\r\nContent-Length: {len(offer.encode())}\r\n\r\n{offer}")
    ws.send(invite)
    raw, peer = pbx.recvfrom(65535)
    forwarded = raw.decode()
    assert forwarded.startswith("INVITE sip:100@local.sip SIP/2.0\r\n")
    assert all(value not in forwarded for value in (TOKEN, PASSWORD, BASIC)) and not fields(forwarded, "X-authorization-jwt")
    rr = fields(forwarded, "Record-Route")
    assert len(rr) == 1
    if registration_call_id is not None:
        register(ws, pbx, 7, call_id=registration_call_id, mobile="refresh")
        check("same-flow mobile refresh while INVITE awaits answer")
    private_contact = f"sip:opaque-pbx@{HOST}:{PBX_PORT};transport=udp"
    if hold:
        pbx.sendto(pbx_reply(forwarded, 180, f"Record-Route: {rr[0]}\r\nContact: <{private_contact}>\r\n"), peer)
        for _ in range(4):
            provisional = ws.recv()
            if provisional.startswith("SIP/2.0 180 "):
                break
            assert provisional.startswith("SIP/2.0 100 ")
        else:
            raise AssertionError("no tagged provisional response")
        update_from_pbx(ws, pbx, peer, forwarded, provisional, call_id, private_contact, 10, early=True)
    pbx.sendto(pbx_reply(forwarded, 200, f"Record-Route: {rr[0]}\r\nContact: <{private_contact}>\r\nContent-Type: application/sdp\r\n", offer), peer)
    final = receive_final(ws)
    assert TOKEN not in final and PASSWORD not in final
    ws.send(dialog_request("ACK", 3, final, call_id))
    ack, ack_peer = pbx.recvfrom(65535)
    assert ack_peer == peer and ack.startswith(b"ACK ")
    if hold:
        update_from_pbx(ws, pbx, peer, forwarded, final, call_id, private_contact, 20, early=False)
    bye_cseq = 4
    failed_refresh = None
    if hold:
        failed_refresh = hold_resume(ws, pbx, peer, final, forwarded, call_id, private_contact)
        bye_cseq = 7
    def pbx_bye():
        target = fields(forwarded, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
        reverse = (f"BYE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK{secrets.token_hex(8)}\r\n"
                   f"From: {fields(final, 'To')[0]}\r\nTo: {fields(final, 'From')[0]}\r\nCall-ID: {call_id}\r\n"
                   f"CSeq: 99 BYE\r\nMax-Forwards: 70\r\nRoute: {rr[0]}\r\nContent-Length: 0\r\n\r\n")
        pbx.sendto(reverse.encode(), peer)
        incoming = ws.recv()
        assert incoming.startswith("BYE ") and fields(incoming, "CSeq") == ["99 BYE"]
        assert fields(incoming, "Call-ID") == [call_id]
        return reverse, incoming

    if crossed == "pbx-first":
        reverse, incoming = pbx_bye()
    outgoing = dialog_request("BYE", bye_cseq, final, call_id)
    ws.send(outgoing)
    bye, bye_peer = pbx.recvfrom(65535)
    assert bye_peer == peer and bye.startswith(b"BYE ")
    if crossed == "ws-first":
        # Hold the response to the handset's BYE until its peer's own BYE
        # has crossed the same dialog, as observed during attended transfer.
        reverse, incoming = pbx_bye()
    if crossed:
        assert fields(bye.decode(), "CSeq") == [f"{bye_cseq} BYE"]
        assert fields(bye.decode(), "Call-ID") == [call_id]
        ws.send(pbx_reply(incoming, 403).decode())
        rejected, source = pbx.recvfrom(65535)
        assert source == peer and rejected.startswith(b"SIP/2.0 403 ")
        assert fields(rejected.decode(), "CSeq") == ["99 BYE"]
        assert fields(rejected.decode(), "Via") == fields(reverse, "Via")
        assert fields(rejected.decode(), "Call-ID") == [call_id]
    pbx.sendto(pbx_reply(bye.decode(), 200), peer)
    bye_ok = receive_final(ws)
    assert fields(bye_ok, "CSeq") == [f"{bye_cseq} BYE"]
    if crossed:
        assert fields(bye_ok, "Call-ID") == [call_id]
        assert fields(bye_ok, "Via") == fields(outgoing, "Via")
    if failed_refresh is not None:
        finish_failed_refresh(ws, pbx, peer, call_id, failed_refresh)
    check(label)




def update_from_pbx(ws, pbx, peer, initial_forwarded, answer, call_id, private_contact, seq, early):
    target = fields(initial_forwarded, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
    route = fields(initial_forwarded, "Record-Route")[0]
    from_header, to_header = fields(answer, "To")[0], fields(answer, "From")[0]
    def make(branch, cseq, body=""):
        content_type = "Content-Type: application/sdp\r\n" if body else ""
        contact = f"Contact: <{private_contact}>\r\n" if early else ""
        return (f"UPDATE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch={branch}\r\n"
                f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {cseq} UPDATE\r\n"
                f"Max-Forwards: 70\r\nRoute: {route}\r\n{contact}{content_type}Content-Length: {len(body.encode())}\r\n\r\n{body}")
    if early:
        # A packet from any UDP peer other than the configured PBX is ignored.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
            stranger.bind((HOST, 0))
            stranger.sendto(make("z9hG4bK-untrusted-update", seq - 1).encode(), peer)
        ws.sock.settimeout(0.4)
        try:
            ws.recv()
            raise AssertionError("untrusted UPDATE reached WS")
        except socket.timeout:
            pass
        finally:
            ws.sock.settimeout(4)
        # No SDP, alternate request target, or Contact-based retargeting is admitted.
        invalid_updates = [
            make("z9hG4bK-invalid-sdp", seq - 1, "v=0\r\n"),
            make("z9hG4bK-invalid-target", seq - 1).replace(target, "sip:other@evil.invalid"),
            make("z9hG4bK-invalid-contact", seq - 1).replace(private_contact, "sip:other@evil.invalid"),
        ]
        for invalid in invalid_updates:
            pbx.sendto(invalid.encode(), peer)
            ws.sock.settimeout(0.4)
            try:
                ws.recv()
                raise AssertionError("invalid UPDATE reached WS")
            except socket.timeout:
                pass
            finally:
                ws.sock.settimeout(4)
            pbx.settimeout(0.4)
            try:
                rejected, source = pbx.recvfrom(65535)
                assert source == peer and rejected.startswith(b"SIP/2.0 4")
            except socket.timeout:
                pass
            finally:
                pbx.settimeout(4)
    if not early:
        pbx.sendto(make("z9hG4bK-stale-update", 10).encode(), peer)
        ws.sock.settimeout(0.4)
        try:
            ws.recv()
            raise AssertionError("stale early-dialog CSeq reached WS")
        except socket.timeout:
            pass
        finally:
            ws.sock.settimeout(4)
        pbx.settimeout(0.4)
        try:
            rejected, source = pbx.recvfrom(65535)
            assert source == peer and rejected.startswith(b"SIP/2.0 4")
        except socket.timeout:
            pass
        finally:
            pbx.settimeout(4)
    request = make(f"z9hG4bK-pbx-update-{seq}", seq)
    pbx.sendto(request.encode(), peer)
    update = ws.recv()
    assert update.startswith("UPDATE sip:m-alice@browser.invalid;transport=ws SIP/2.0\r\n")
    assert fields(update, "CSeq") == [f"{seq} UPDATE"]
    assert fields(update, "From") == [from_header] and fields(update, "To") == [to_header]
    assert update.split("\r\n\r\n", 1)[1] == ""
    if early:
        assert private_contact not in " ".join(fields(update, "Contact"))
    ws.send(pbx_reply(update, 200, "Contact: <sip:m-alice@browser.invalid;transport=ws>\r\n").decode())
    response, source = pbx.recvfrom(65535)
    assert source == peer and response.startswith(b"SIP/2.0 200 ")
    assert "browser.invalid" not in " ".join(fields(response.decode(), "Contact"))
    assert fields(response.decode(), "CSeq") == [f"{seq} UPDATE"]
    pbx.sendto(request.encode(), peer)
    duplicate, source = pbx.recvfrom(65535)
    assert source == peer and duplicate == response
    ws.sock.settimeout(0.4)
    try:
        ws.recv()
        raise AssertionError("duplicate UPDATE reached WS")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)
    changed = request.replace("Max-Forwards: 70", "Max-Forwards: 69")
    pbx.sendto(changed.encode(), peer)
    ws.sock.settimeout(0.4)
    try:
        ws.recv()
        raise AssertionError("altered duplicate UPDATE reached WS")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)
    pbx.settimeout(0.4)
    try:
        rejected, source = pbx.recvfrom(65535)
        assert source == peer and rejected.startswith(b"SIP/2.0 4")
    except socket.timeout:
        pass
    finally:
        pbx.settimeout(4)
    if not early:
        ws.send(dialog_request("UPDATE", 99, answer, call_id))
        no_pbx(pbx)
        ws.sock.settimeout(0.4)
        try:
            denied = ws.recv()
            assert denied.startswith("SIP/2.0 4")
        except socket.timeout:
            pass
        finally:
            ws.sock.settimeout(4)
    check(("early" if early else "confirmed") + " bodyless PBX UPDATE on pinned WS dialog")

def hold_resume(ws, pbx, peer, initial, initial_forwarded, call_id, private_contact):
    offer = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=synthetic\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=sendonly\r\n"
    resume = offer.replace("a=sendonly", "a=sendrecv")
    for seq, body in ((4, offer), (5, resume)):
        request = dialog_request("INVITE", seq, initial, call_id, body)
        if seq == 5:
            # SIP.js exposes an outbound Contact but may omit the flag in
            # the 200 response to a subsequent PBX-originated re-INVITE.
            request = request.replace(";transport=ws>", ";transport=ws;ob>")
        ws.send(request)
        raw, source = pbx.recvfrom(65535)
        invite = raw.decode()
        assert source == peer and invite.startswith(f"INVITE {private_contact} SIP/2.0\r\n")
        assert fields(invite, "CSeq") == [f"{seq} INVITE"]
        assert fields(invite, "From") == fields(initial, "From")
        assert fields(invite, "To") == fields(initial, "To")
        assert invite.split("\r\n\r\n", 1)[1] == body
        assert "browser.invalid" not in " ".join(fields(invite, "Contact"))
        pbx.sendto(pbx_reply(invite, 200, f"Contact: <{private_contact}>\r\nContent-Type: application/sdp\r\n", body), peer)
        answer = receive_final(ws)
        assert fields(answer, "CSeq") == [f"{seq} INVITE"]
        assert answer.split("\r\n\r\n", 1)[1] == body
        assert private_contact not in " ".join(fields(answer, "Contact"))
        ws.send(dialog_request("ACK", seq, initial, call_id))
        ack, source = pbx.recvfrom(65535)
        assert source == peer and ack.startswith(f"ACK {private_contact} SIP/2.0\r\n".encode())
        assert fields(ack.decode(), "CSeq") == [f"{seq} ACK"]
    check("WS hold and resume retain PBX target, SDP and ACK")

    # Exercise the reverse target-refresh direction on the same established
    # dialog. The PBX's Request-URI is the host-issued Contact it saw earlier.
    target = fields(initial_forwarded, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
    route = fields(initial_forwarded, "Record-Route")[0]
    from_header = fields(initial, "To")[0]
    to_header = fields(initial, "From")[0]
    for seq, body in ((50, offer), (51, resume)):
        raw = (f"INVITE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK-pbx-refresh-{seq}\r\n"
               f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} INVITE\r\n"
               f"Max-Forwards: 70\r\nRoute: {route}\r\nContact: <{private_contact}>\r\n"
               f"Content-Type: application/sdp\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}")
        pbx.sendto(raw.encode(), peer)
        invite = ws.recv()
        assert invite.startswith("INVITE ") and fields(invite, "CSeq") == [f"{seq} INVITE"]
        flag = ";ob" if seq == 50 else ""
        assert invite.startswith(f"INVITE sip:m-alice@browser.invalid;transport=ws{flag} SIP/2.0\r\n")
        assert invite.split("\r\n\r\n", 1)[1] == body
        assert private_contact not in " ".join(fields(invite, "Contact"))
        ws.send(pbx_reply(invite, 200, "Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nContent-Type: application/sdp\r\n", body).decode())
        for _ in range(4):
            data, source = pbx.recvfrom(65535)
            answer = data.decode()
            if answer.startswith("SIP/2.0 200 "):
                break
            assert answer.startswith("SIP/2.0 100 ")
        else:
            raise AssertionError("no PBX hold response")
        assert source == peer and fields(answer, "CSeq") == [f"{seq} INVITE"]
        assert answer.split("\r\n\r\n", 1)[1] == body
        assert "browser.invalid" not in " ".join(fields(answer, "Contact"))
        ack = (f"ACK {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK-pbx-ack-{seq}\r\n"
               f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} ACK\r\n"
               f"Max-Forwards: 70\r\nRoute: {route}\r\nContent-Length: 0\r\n\r\n")
        pbx.sendto(ack.encode(), peer)
        forwarded_ack = ws.recv()
        assert forwarded_ack.startswith("ACK sip:m-alice@browser.invalid;transport=ws SIP/2.0\r\n")
        assert fields(forwarded_ack, "CSeq") == [f"{seq} ACK"]
    check("PBX hold and resume retain WS target, SDP and ACK")
    transfer_notify_replay(ws, pbx, peer, initial, call_id, target, route, from_header, to_header)

    # A non-2xx ACK belongs to the INVITE transaction and reuses its branch.
    # It must stop UDP final-response retransmissions even if the URI is an
    # exposed dialog alias rather than the native private target.
    seq = 62
    branch = "z9hG4bK-pbx-failed-refresh"
    rejected = (f"INVITE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch={branch}\r\n"
                f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} INVITE\r\n"
                f"Max-Forwards: 70\r\nRoute: {route}\r\nContact: <{private_contact}>\r\n"
                f"Content-Type: application/sdp\r\nContent-Length: {len(offer.encode())}\r\n\r\n{offer}")
    pbx.sendto(rejected.encode(), peer)
    refresh = ws.recv()
    assert refresh.startswith("INVITE ") and fields(refresh, "CSeq") == [f"{seq} INVITE"]
    trying, source = pbx.recvfrom(65535)
    assert source == peer and trying.startswith(b"SIP/2.0 100 ")
    return (refresh, target, branch, from_header, to_header, route, seq)



def transfer_notify_replay(ws, pbx, peer, initial, call_id, target, route, from_header, to_header):
    refer = dialog_request("REFER", 6, initial, call_id).replace(
        "Content-Length: 0\r\n", "Refer-To: <sip:100@local.sip>\r\nContent-Length: 0\r\n")
    ws.send(refer)
    raw, source = pbx.recvfrom(65535)
    forwarded = raw.decode()
    assert source == peer and forwarded.startswith("REFER ")
    refer_seq = fields(forwarded, "CSeq")[0].split()[0]
    pbx.sendto(pbx_reply(forwarded, 202), peer)
    accepted = ws.recv()
    assert accepted.startswith("SIP/2.0 202 ") and fields(accepted, "CSeq") == ["6 REFER"]

    notifications = []
    for seq, state, body in ((60, "active;expires=300", "SIP/2.0 180 Ringing"),
                             (61, "terminated;reason=noresource", "SIP/2.0 200 OK")):
        raw = (f"NOTIFY {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK-notify-{seq}\r\n"
               f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} NOTIFY\r\n"
               f"Max-Forwards: 70\r\nRoute: {route}\r\nEvent: refer;id={refer_seq}\r\n"
               f"Subscription-State: {state}\r\nContent-Type: message/sipfrag;version=2.0\r\n"
               f"Content-Length: {len(body.encode())}\r\n\r\n{body}")
        pbx.sendto(raw.encode(), peer)
        received = ws.recv()
        assert received.startswith("NOTIFY ") and fields(received, "CSeq") == [f"{seq} NOTIFY"]
        notifications.append((raw, received))
    # Retransmit the earlier in-flight transaction only after the later final
    # NOTIFY. It must not be rejected or delivered as a fresh notification.
    pbx.sendto(notifications[0][0].encode(), peer)
    no_pbx(pbx)
    wrong = notifications[0][0].replace("z9hG4bK-notify-60", "z9hG4bK-notify-forged")
    pbx.sendto(wrong.encode(), peer)
    ws.sock.settimeout(0.4)
    try:
        unexpected = ws.recv()
        raise AssertionError("wrong-branch NOTIFY reached WS")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)
    pbx.settimeout(0.4)
    try:
        failure, source = pbx.recvfrom(65535)
        assert source == peer and failure.startswith(b"SIP/2.0 481 ")
    except socket.timeout:
        pass
    finally:
        pbx.settimeout(4)
    for _, received in notifications:
        ws.send(pbx_reply(received, 200).decode())
    replies = set()
    for _ in range(2):
        response, source = pbx.recvfrom(65535)
        assert source == peer and response.startswith(b"SIP/2.0 200 ")
        replies.add(fields(response.decode(), "CSeq")[0])
    assert replies == {"60 NOTIFY", "61 NOTIFY"}
    check("rapid NOTIFY retransmission is exact and wrong branch fails closed")

def finish_failed_refresh(ws, pbx, peer, call_id, context):
    refresh, target, branch, from_header, to_header, route, seq = context
    ws.send(pbx_reply(refresh, 488).decode())
    downstream_ack = ws.recv()
    assert downstream_ack.startswith("ACK ") and fields(downstream_ack, "CSeq") == [f"{seq} ACK"]
    for _ in range(4):
        raw, source = pbx.recvfrom(65535)
        response = raw.decode()
        if response.startswith("SIP/2.0 488 "):
            break
        assert response.startswith("SIP/2.0 100 ")
    else:
        raise AssertionError("no failed refresh response")
    assert source == peer and fields(response, "CSeq") == [f"{seq} INVITE"]
    ack = (f"ACK {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch={branch}\r\n"
           f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} ACK\r\n"
           f"Max-Forwards: 70\r\nRoute: {route}\r\nContent-Length: 0\r\n\r\n")
    pbx.sendto(ack.replace(branch, branch + "-forged").encode(), peer)
    pbx.settimeout(2)
    repeated, source = pbx.recvfrom(65535)
    assert source == peer and repeated.startswith(b"SIP/2.0 488 ")
    pbx.sendto(ack.encode(), peer)
    pbx.settimeout(1.3)
    try:
        unexpected, _ = pbx.recvfrom(65535)
        raise AssertionError("non-2xx response retransmitted after ACK")
    except socket.timeout:
        pass
    finally:
        pbx.settimeout(4)
    check("PBX non-2xx ACK stops refresh response retransmissions")


def stale_live_reconnect(old, replacement, pbx, server):
    # Both WS sockets remain open. The same synthetic mobile identity obtains
    # a freshly confirmed binding on the replacement flow.
    register(replacement, pbx, 1, call_id=secrets.token_hex(8), mobile="full")
    call_id = secrets.token_hex(8) + "@lab.invalid"
    branch = "z9hG4bK-inbound-reconnect"
    target = f"sip:m-alice@{HOST}:{server[1]}"
    invite = (f"INVITE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch={branch}\r\n"
              f"From: <sip:caller@local.sip>;tag=pbx-caller\r\nTo: <sip:m-alice.blue@local.sip>\r\n"
              f"Call-ID: {call_id}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n"
              f"Contact: <sip:caller@{HOST}:{PBX_PORT}>\r\nContent-Length: 0\r\n\r\n")
    pbx.sendto(invite.encode(), server)
    trying, peer = pbx.recvfrom(65535)
    assert peer == server and trying.startswith(b"SIP/2.0 100 ")
    forwarded = replacement.recv()
    assert forwarded.startswith("INVITE ") and fields(forwarded, "Call-ID") == [call_id]
    old.sock.settimeout(0.4)
    try:
        old.recv()
        raise AssertionError("stale live WS received inbound INVITE")
    except socket.timeout:
        pass
    finally:
        old.sock.settimeout(4)
    routes = fields(forwarded, "Record-Route")
    assert len(routes) == 1
    replacement.send(pbx_reply(forwarded, 200, f"Record-Route: {routes[0]}\r\nContact: <sip:m-alice@browser.invalid;transport=ws>\r\n").decode())
    response, peer = pbx.recvfrom(65535)
    response = response.decode()
    assert peer == server and response.startswith("SIP/2.0 200 ")
    assert fields(response, "Call-ID") == [call_id]
    exposed_target = fields(response, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
    route = fields(response, "Record-Route")[0]
    from_header, to_header = fields(response, "From")[0], fields(response, "To")[0]
    def in_dialog(method, seq):
        return (f"{method} {exposed_target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK-reconnect-{method}\r\n"
                f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} {method}\r\n"
                f"Max-Forwards: 70\r\nRoute: {route}\r\nContent-Length: 0\r\n\r\n")
    pbx.sendto(in_dialog("ACK", 1).encode(), server)
    ack = replacement.recv()
    assert ack.startswith("ACK ") and fields(ack, "Call-ID") == [call_id]
    pbx.sendto(in_dialog("BYE", 2).encode(), server)
    bye = replacement.recv()
    assert bye.startswith("BYE ") and fields(bye, "Call-ID") == [call_id]
    replacement.send(pbx_reply(bye, 200).decode())
    bye_ok, peer = pbx.recvfrom(65535)
    assert peer == server and bye_ok.startswith(b"SIP/2.0 200 ")
    check("stale live same-device flow excluded from PBX call")

def main():
    if not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("run this loopback fixture inside Docker with --network none")
    if len(sys.argv) != 3:
        raise SystemExit("usage: access_server_wire.py KSIP_BINARY POLICY_COMPONENT")
    with tempfile.TemporaryDirectory(prefix="ksip-access-server-") as tmp:
        root = Path(tmp)
        os.chmod(root, 0o700)
        policy = root / "policy.wasm"
        policy.write_bytes(Path(sys.argv[2]).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [{"username": "m-alice.blue", "password": PASSWORD}]}))
        snapshot.chmod(0o600)
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pbx.bind((HOST, PBX_PORT))
        pbx.settimeout(4)
        http = ThreadingHTTPServer((HOST, 0), Introspection)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        gateway = ThreadingHTTPServer((HOST, 0), PushGateway)
        gateway_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        gateway_thread.start()
        udp, ws_port = free_port(socket.SOCK_DGRAM), free_port()
        cfg = root / "server.toml"
        cfg.write_text(f"""[server]
listen = '{HOST}:{udp}'
workers = 1
queue_capacity = 16
[routing]
component = 'policy.wasm'
{"profile = 'csharp-access'" if os.getenv("KSIP_TEST_CSHARP_ACCESS") == "1" else ""}
[application]
domain = 'local.sip'
[websocket]
ws_listen = '{HOST}:{ws_port}'
allowed_origins = []
[access]
dial_users = ['100']
ws_advertised = '{HOST}:{ws_port}'
advertised = '{HOST}:{udp}'
upstream = '{HOST}:{PBX_PORT}'
allowed_sip_domain = 'local.sip'
upstream_realm = 'pbx.invalid'
credential_snapshot = 'credentials.json'
credential_max_age_seconds = 300
pending_capacity = 16
registration_timeout_ms = 4000
[[access.accounts]]
sip_user = 'm-alice'
identity_name = 'alice'
tenant_code = 'blue'
upstream_username = 'm-alice.blue'
[access.introspection]
endpoint = '{HOST}:{http.server_port}'
path = '/introspect'
tenant_header = 'X-Tenant-Id'
basic_secret_ref = 'env:KSIP_TEST_BASIC'
issuer = 'https://issuer.invalid'
audience = 'ksip'
timeout_ms = 2000
trusted_isolated_network = true
[access.push]
parking_host = 'park.invalid'
journal_path = '{root / "push.journal"}'
endpoint = '{HOST}:{gateway.server_port}'
hmac_secret_ref = 'env:KSIP_TEST_PUSH'
timeout_ms = 2000
trusted_isolated_network = true
""")
        env = os.environ.copy()
        env["KSIP_TEST_BASIC"] = BASIC
        env["KSIP_TEST_PUSH"] = PUSH_SECRET
        with (root / "server.log").open("w+b") as log:
            server = subprocess.Popen([sys.argv[1], "--config", str(cfg)], env=env, stdout=log, stderr=log)
            clients = []
            try:
                deadline = time.monotonic() + 30
                while True:
                    if server.poll() is not None:
                        raise AssertionError("server exited during startup")
                    try:
                        client = Ws(ws_port)
                        clients.append(client)
                        break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < deadline, "server startup timeout"
                        time.sleep(0.05)
                check("websocket handshake")
                client.send(request("REGISTER", 1, BAD_TOKEN))
                denied = client.recv()
                assert denied.startswith("SIP/2.0 403 ")
                no_pbx(pbx)
                check("inactive token denied before PBX")
                # Start at the observed post-wake registration; this case does not
                # simulate the push itself. Use one WS flow and the same Call-ID,
                # with synthetic identities, static hostnames and mock endpoints.
                regression_call_id = secrets.token_hex(8)
                first_reg = register(client, pbx, 1, call_id=regression_call_id, mobile="full")
                assert first_reg == (1, 2), "initial upstream CSeq sequence changed"
                publications = wait_push_events(1)
                assert len(publications) == 1
                assert publications[0][:3] == ("PUT", "/internal/v1/push-bindings", "local.sip")
                assert publications[0][3] in ("sip:m-alice.blue@local.sip", "sip:m-alice@local.sip")
                assert publications[0][4] == "synthetic-device"
                failed_reg = register(client, pbx, 2, call_id=regression_call_id, mobile="refresh", static_only=True)
                assert failed_reg == (2, 3), "refresh upstream CSeq sequence changed"
                # Allow the bounded asynchronous publisher to run. No publication
                # may be created for a registration that failed commit validation.
                time.sleep(2.2)  # Longer than the configured two-second push deadline.
                assert push_events() == publications, "static-only failure published a binding"
                recovered_reg = register(client, pbx, 3, call_id=regression_call_id, mobile="refresh")
                assert recovered_reg == (3, 4), "recovery upstream CSeq sequence changed"
                publications = wait_push_events(2)
                assert len(publications) == 2
                assert publications[1] == ("POST", "/internal/v1/push-bindings/refresh", "local.sip", publications[0][3], "synthetic-device")
                assert all("park.invalid" not in str(event) for event in publications)
                check("static-only PBX refresh rejected without publication; valid refresh recovers")
                client.close()
                clients.remove(client)
                time.sleep(0.2)
                client = Ws(ws_port)
                clients.append(client)
                registration_call_id = secrets.token_hex(8)
                first = register(client, pbx, 2, call_id=registration_call_id, mobile="full")
                second = register(client, pbx, 3, call_id=registration_call_id, mobile="refresh")
                third = register(client, pbx, 4, call_id=registration_call_id, mobile="refresh")
                assert first[1] == second[0] and second[1] == third[0]
                check("rapid same-flow mobile registration and refresh")
                register(client, pbx, 5, call_id=registration_call_id, mobile="refresh", invalid_reply=True)
                check("invalid upstream registration response yields local 502")
                register(client, pbx, 6, call_id=registration_call_id, mobile="refresh", reject_final=True)
                check("upstream registration 4xx is separately diagnosed")
                check("JWT, WASM, Digest retry and Contact-only expiry")
                call(client, pbx, hold=True, registration_call_id=registration_call_id)
                client.send(request("INVITE", 3, target="sip:999@local.sip"))
                # Some rejected requests are intentionally dropped; neither path may reach PBX.
                no_pbx(pbx)
                check("unknown target did not reach PBX")
                replacement = Ws(ws_port)
                clients.append(replacement)
                stale_live_reconnect(client, replacement, pbx, (HOST, udp))
                replacement.close()
                clients.remove(replacement)
                client.close()
                clients.remove(client)
                time.sleep(0.2)
                other = Ws(ws_port)
                clients.append(other)
                other.send(request("INVITE", 4, target="sip:100@local.sip"))
                no_pbx(pbx)
                check("replacement flow denied before registration")
                register(other, pbx, 5)
                check("registration after flow disconnect")
                call(other, pbx, "replacement flow can call after registration")
                for order in ("pbx-first", "ws-first"):
                    call(other, pbx, f"{order} crossed BYEs preserve independent WS 403 and PBX 200", crossed=order)
            finally:
                for client in clients:
                    client.close()
                server.terminate()
                try:
                    server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                http.shutdown()
                thread.join(timeout=3)
                http.server_close()
                gateway.shutdown()
                gateway_thread.join(timeout=3)
                gateway.server_close()
                assert PushGateway.error is None, "synthetic push gateway validation failed"
                pbx.close()
                log.flush()
                log.seek(0)
                output = log.read()
                assert all(secret.encode() not in output for secret in (TOKEN, BAD_TOKEN, PASSWORD, BASIC, PUSH_TOKEN, PUSH_SECRET)), "credential in server output"
                if "invalid upstream registration response yields local 502" in PASSED:
                    assert b"REGISTER commit invalid response" in output, "missing bounded registration failure diagnostic"
                if "upstream registration 4xx is separately diagnosed" in PASSED:
                    assert b"REGISTER upstream 4xx final" in output, "missing upstream failure diagnostic"
                if "unknown target did not reach PBX" in PASSED:
                    assert b"destination denied" in output, "unknown target was not denied by call policy"
                assert server.returncode in (0, -15), f"server exit {server.returncode}"
        check("server logs do not contain synthetic credentials")
        print(f"PASS {len(PASSED)} access-profile scenarios", flush=True)


if __name__ == "__main__":
    main()
