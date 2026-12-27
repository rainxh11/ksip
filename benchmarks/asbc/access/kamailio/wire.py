"""Real loopback Kamailio fixture, run in Linux Docker with --network none.

Public load interface: with registered_client() as (ws, pid). The upstream
registration socket is released before yielding. No file or host network I/O
is needed by the caller, except the mounted public synthetic helpers/config.
"""
from contextlib import contextmanager
import os
import hashlib
import json
import http.client
import re
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs

import access_server_wire as sip
import subscriptions as feature


HOST = "127.0.0.1"
PROXY = (HOST, 5060)
UPSTREAM = (HOST, 5090)


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.bind(UPSTREAM)
    return sock


def recv_udp(sock, method=None):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        raw, peer = sock.recvfrom(65535)
        text = raw.decode()
        if method and not text.startswith(method + " "):
            assert text.startswith("SIP/2.0 100 "), text.split("\r\n", 1)[0]
            continue
        return text, peer
    raise AssertionError("upstream receive timed out")


def recv_ws(ws, prefix):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        text = ws.recv()
        if text.startswith(prefix):
            return text
        assert text.startswith("SIP/2.0 100 "), text.split("\r\n", 1)[0]
    raise AssertionError("WS receive timed out")


def assert_quiet(sock):
    before = sock.gettimeout()
    sock.settimeout(0.15)
    try:
        sock.recvfrom(65535)
    except socket.timeout:
        return
    finally:
        sock.settimeout(before)
    raise AssertionError("unauthorized traffic reached the upstream")


def assert_no_final_or_request(ws):
    ws.sock.settimeout(0.2)
    try:
        while True:
            message = ws.recv()
            assert message.startswith("SIP/2.0 100 "), message.split("\r\n", 1)[0]
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)


class MockHttp(sip.Introspection):
    def do_POST(self):
        if self.path == "/introspect" and self.server.second:
            assert self.headers.get("Authorization") == "Basic " + sip.BASIC
            size = int(self.headers.get("Content-Length", "0"))
            assert 0 < size <= 4096
            body = parse_qs(self.rfile.read(size).decode())
            token = body.get("token", [""])[0]
            identity = ("alice", "blue") if token == sip.TOKEN else (
                ("bob", "green") if token == self.server.second[0] else ("", ""))
            data = json.dumps({"active": bool(identity[0]), "sub": identity[0],
                "tenant_code": identity[1], "exp": int(time.time()) + 300,
                "iss": "https://issuer.invalid", "aud": "ksip"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/digest":
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 128:
                self.send_error(400)
                return
            body = parse_qs(self.rfile.read(size).decode(), strict_parsing=True)
            nonce = body.get("nonce", [""])[0]
            if set(body) not in ({"nonce"}, {"nonce", "account"}) or body.get("account", ["alice"]) not in (["alice"], ["bob"]) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
                self.send_error(400)
                return
            try:
                password = (self.server.second[1] if body.get("account") == ["bob"] and self.server.second else
                            self.server.credentials() if self.server.credentials and "account" not in body else None)
            except Exception:
                password = None
            if not isinstance(password, str) or not 0 < len(password) <= 1024:
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
            cnonce = secrets.token_hex(16)
            username = "m-bob.green" if body.get("account") == ["bob"] else "m-alice.blue"
            ha1 = digest(f"{username}:pbx.invalid:{password}")
            ha2 = digest("REGISTER:sip:local.sip")
            result = digest(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}")
            value = (f'Digest username="{username}", realm="pbx.invalid", nonce="{nonce}", '
                     f'uri="sip:local.sip", response="{result}", algorithm=SHA-256, '
                     f'qop=auth, nc=00000001, cnonce="{cnonce}"').encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value)
            return
        if self.path in ("/recheck", "/cancelled"):
            self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == "/cancelled":
                self.server.release.set()
            else:
                self.server.selected.set()
            ready = self.server.release.wait(0.8)
            self.send_response(200 if ready else 503)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path != "/wake":
            return super().do_POST()
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 1024:
            self.send_error(400)
            return
        body = parse_qs(self.rfile.read(size).decode())
        call = body.get("call_id", [""])[0]
        token = secrets.token_hex(16)
        if self.server.journal:
            assert body.get("device") == ["alice-blue-browser"]
            token = self.server.journal.record("invite", call, token)
        self.server.tokens[call] = token
        self.server.wakes.append((body.get("device", [""])[0], call))
        self.send_response(200)
        self.send_header("Content-Length", str(len(token)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(token.encode())


class Router:
    """Owns synthetic introspection, process group, WS clients and temp files."""

    def __init__(self, *, parking=False, barrier=False, credentials=None, topology=False, media_lab=False, failover=False, management=False, second=None):
        if second is not None and (len(second) != 2 or not all(isinstance(x, str) and x for x in second) or second[0] == sip.TOKEN):
            raise ValueError("second tenant requires a distinct token and password")
        self.second = second
        self.management = management
        self.management_secret = secrets.token_hex(32)
        self.failover = failover
        self.media_lab = media_lab
        self.parking = parking
        self.barrier = barrier
        self.credentials = credentials
        self.topology = topology

    def __enter__(self):
        assert Path("/.dockerenv").is_file()
        if self.media_lab:
            from bridge import check_network
            check_network()
        else:
            assert set(os.listdir("/sys/class/net")) == {"lo"}, "run only in Linux Docker with --network none"
        self.temp = tempfile.TemporaryDirectory(prefix="ksip-kamailio-")
        self.log = open(Path(self.temp.name) / "server.log", "w+b")
        self.http = ThreadingHTTPServer((HOST, 0), MockHttp)
        self.http.credentials = self.credentials
        self.http.second = self.second
        self.http.journal = None
        self.http.wakes = []
        self.http.tokens = {}
        self.http.selected = threading.Event()
        self.http.release = threading.Event()
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.clients = []
        self.process = None
        try:
            template = Path(__file__).with_name("kamailio.cfg").read_text()
            config = template.replace("@BASIC@", sip.BASIC).replace("@HTTP_PORT@", str(self.http.server_port)).replace("@SERVICE@", feature.SERVICE).replace("@PARKING@", "1" if self.parking else "0")
            config = config.replace("@FAILOVER@", "1" if self.failover else "0").replace("@RECHECK_BARRIER@", "1" if self.barrier else "0").replace("@TOPOLOGY@", "1" if self.topology else "0")
            config = config.replace("@SECOND@", "1" if self.second else "0").replace("@DOUBLE_RR@", "0" if self.second else "2")
            config = config.replace("@MANAGEMENT@", "1" if self.management else "0").replace("@MANAGEMENT_SECRET@", self.management_secret)
            path = Path(self.temp.name) / "kamailio.cfg"
            path.write_text(config)
            syntax = subprocess.run(["kamailio", "-c", "-f", str(path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
            if syntax.returncode:
                # Syntax diagnostics contain only line references and module names.
                raise AssertionError("configuration validation failed:\n" + syntax.stdout.decode())
            self.process = subprocess.Popen(
                ["kamailio", "-DD", "-E", "-m", "32", "-M", "8", "-f", str(path), "-P", str(Path(self.temp.name) / "pid")],
                stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True,
            )
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                assert self.process.poll() is None, "Kamailio exited during startup"
                try:
                    self.ws = self.client()
                    return self
                except (ConnectionRefusedError, socket.timeout):
                    time.sleep(0.03)
            raise AssertionError("Kamailio did not become ready")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def client(self):
        ws = sip.Ws(5080)
        self.clients.append(ws)
        return ws

    def register(self, pbx, *, ws=None, expires=60, seq=1, call_id=None, wake=None):
        ws = ws or self.ws
        message = sip.request("REGISTER", seq, call_id=call_id)
        message = message.replace("expires=60", f"expires={expires}")
        if wake:
            message = message.replace("\r\n\r\n", f"\r\nX-Lab-Wake: {wake}\r\n\r\n")
        ws.send(message)
        forwarded, peer = recv_udp(pbx, "REGISTER")
        assert peer == PROXY
        assert not sip.fields(forwarded, "Authorization")
        assert not sip.fields(forwarded, "X-authorization-jwt")
        assert not sip.fields(forwarded, "X-Lab-Wake")
        assert not wake or wake not in forwarded
        assert sip.TOKEN not in forwarded
        assert sip.fields(forwarded, "Contact") == [f"<sip:m-alice.blue@127.0.0.1:5060>;expires={expires}"]
        # Before upstream success even the authenticated flow has no binding.
        return forwarded, peer

    def confirm(self, pbx, message, peer, *, ws=None, status=200, expires=60):
        pbx.sendto(sip.pbx_reply(message, status, f"Expires: {expires}\r\n"), peer)
        return recv_ws(ws or self.ws, f"SIP/2.0 {status} ")

    def __exit__(self, exc_type, *_):
        for ws in self.clients:
            ws.close()
        if self.process is not None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=3)
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=2)
        if exc_type and os.environ.get("KSIP_KAMAILIO_DEBUG"):
            self.log.seek(0)
            diagnostic = self.log.read().decode(errors="replace")
            for value in (sip.TOKEN, sip.BAD_TOKEN, sip.BASIC, feature.SERVICE, self.management_secret, *(self.second or ()), *self.http.tokens.values()):
                diagnostic = diagnostic.replace(value, "[redacted]")
            print(diagnostic[-8000:], file=sys.stderr)
        self.log.close()
        self.temp.cleanup()


@contextmanager
def registered_client():
    """Yield (WS client, master PID) with successful upstream-confirmed binding.

    PID is the live Kamailio master started with -DD, leading its own process
    group. All Kamailio workers descend from it. UDP :5090 is free at yield.
    Binding lasts 60 seconds; callers must keep measured trials within it.
    """
    with Router() as router:
        with udp() as pbx:
            message, peer = router.register(pbx)
            router.confirm(pbx, message, peer)
        yield router.ws, router.process.pid


def inbound_request(method="INVITE", *, call_id=None, seq=1, from_value=None, to_value=None, routes=()):
    call_id = call_id or secrets.token_hex(10) + "@lab.invalid"
    from_value = from_value or "<sip:100@pbx.invalid>;tag=upstream"
    to_value = to_value or "<sip:m-alice.blue@local.sip>"
    route_headers = "".join(f"Route: {route}\r\n" for route in routes)
    return (f"{method} sip:m-alice@127.0.0.1:5060 SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP 127.0.0.1:5090;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
            f"From: {from_value}\r\nTo: {to_value}\r\nCall-ID: {call_id}\r\n"
            f"CSeq: {seq} {method}\r\nMax-Forwards: 70\r\n{route_headers}"
            "Contact: <sip:100@127.0.0.1:5090>\r\nContent-Length: 0\r\n\r\n")


def response(message, code=200):
    rr = "".join(f"Record-Route: {value}\r\n" for value in sip.fields(message, "Record-Route"))
    return sip.pbx_reply(message, code, rr + "Contact: <sip:m-alice@browser.invalid;transport=ws>\r\n").decode()


def ws_dialog_request(method, original, reply, *, reverse=False):
    from_value = sip.fields(original, "From")[0]
    to_value = sip.fields(reply, "To")[0]
    if reverse:
        from_value, to_value = to_value, from_value
    routes = sip.fields(original if reverse else reply, "Record-Route")
    if not reverse:
        routes = list(reversed(routes))
    text = sip.request(method, 2, call_id="unused", target="sip:100@local.sip")
    lines = text.split("\r\n")
    replacements = {"From": from_value, "To": to_value, "Call-ID": sip.fields(original, "Call-ID")[0]}
    lines = [f"{name}: {replacements[name]}" if (name := line.split(":", 1)[0]) in replacements else line for line in lines]
    return "\r\n".join(lines).replace("Max-Forwards: 70\r\n", "Max-Forwards: 70\r\n" + "".join(f"Route: {r}\r\n" for r in routes))


class WireCases(unittest.TestCase):
    def test_management_notify_and_denials(self):
        body = '{"Id":"m-alice","CommandText":"check-sync"}'
        with Router(management=True) as r, udp() as pbx:
            def command(payload=body, *, method="POST", token=None, path="/v1/notify"):
                conn = http.client.HTTPConnection(HOST, 5081, timeout=3)
                try:
                    conn.request(method, path, payload, {"Authorization": "Bearer " + (token if token is not None else r.management_secret)})
                    reply = conn.getresponse()
                    reply.read()
                    return reply.status
                finally:
                    conn.close()

            def lookup(payload='{"Id":"m-alice"}', **kwargs):
                return command(payload, path="/v1/registration", **kwargs)

            self.assertEqual(command(), 412)
            self.assertEqual(lookup(), 412)
            registration, peer = r.register(pbx)
            self.assertEqual(command(), 412)
            self.assertEqual(lookup(), 412)
            r.confirm(pbx, registration, peer, status=403)
            self.assertEqual(command(), 412)
            self.assertEqual(lookup(), 412)
            registration, peer = r.register(pbx, seq=2)
            r.confirm(pbx, registration, peer)
            self.assertEqual(lookup(), 200)
            self.assertEqual(lookup(token="wrong"), 403)
            self.assertEqual(lookup(body), 400)
            self.assertEqual(lookup('{"Id":"bob"}'), 400)
            for payload, method, token, expected in (
                (body, "POST", "wrong", 403),
                (body, "GET", None, 403),
                ('{"Id":"bob","CommandText":"check-sync"}', "POST", None, 400),
                ('{"Id":"m-alice","CommandText":"other"}', "POST", None, 400),
                ('{"Id":"m-alice","Id":"bob","CommandText":"check-sync"}', "POST", None, 400),
                ('{"Id":"m-alice","CommandText":"check-sync","destination":"sip:evil@invalid"}', "POST", None, 400),
                (body + " " * 2048, "POST", None, 400),
            ):
                self.assertEqual(command(payload, method=method, token=token), expected)
            assert_no_final_or_request(r.ws)
            self.assertEqual(command(), 200)
            notify = recv_ws(r.ws, "NOTIFY ")
            self.assertEqual(sip.fields(notify, "Event"), ["check-sync"])
            self.assertNotIn(r.management_secret, notify)
            r.ws.send(response(notify))
            limited = 0
            for _ in range(5):
                status = command()
                if status == 429:
                    limited += 1
                else:
                    self.assertEqual(status, 200)
                    r.ws.send(response(recv_ws(r.ws, "NOTIFY ")))
            self.assertGreater(limited, 0)
            self.assertEqual(lookup(), 200)
            assert_no_final_or_request(r.ws)
            r.ws.close()
            self.assertEqual(command(), 412)
            self.assertEqual(lookup(), 412)
            r.log.flush()
            r.log.seek(0)
            self.assertNotIn(r.management_secret.encode(), r.log.read())

    def test_management_disabled_by_default(self):
        with Router() as r:
            conn = http.client.HTTPConnection(HOST, 5081, timeout=3)
            try:
                conn.request("POST", "/v1/notify", '{"Id":"m-alice","CommandText":"check-sync"}', {"Authorization": "Bearer " + r.management_secret})
                reply = conn.getresponse()
                self.assertEqual(reply.status, 403)
                reply.read()
            finally:
                conn.close()

    def test_management_does_not_follow_replacement_binding(self):
        with Router(management=True, barrier=True) as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            conn = http.client.HTTPConnection(HOST, 5081, timeout=3)
            try:
                conn.request("POST", "/v1/notify", '{"Id":"m-alice","CommandText":"check-sync"}', {"Authorization": "Bearer " + r.management_secret})
                reply = conn.getresponse()
                self.assertEqual(reply.status, 200)
                reply.read()
                self.assertTrue(r.http.selected.wait(2))
                replacement = r.client()
                registration, peer = r.register(pbx, ws=replacement, seq=2)
                r.confirm(pbx, registration, peer, ws=replacement)
                r.http.release.set()
                assert_no_final_or_request(replacement)
                assert_no_final_or_request(r.ws)
            finally:
                r.http.release.set()
                conn.close()

    def test_topology_inbound_dialog(self):
        with Router(credentials=lambda: "synthetic", topology=True) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            nonce = secrets.token_hex(16)
            challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
            pbx.sendto(sip.pbx_reply(reg, 401, challenge), peer)
            retry, peer = recv_udp(pbx, "REGISTER")
            contact = sip.fields(retry, "Contact")[0]
            pbx.sendto(sip.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
            recv_ws(r.ws, "SIP/2.0 200 ")
            invite = inbound_request()
            original_via = sip.fields(invite, "Via")[0]
            pbx.sendto(invite.encode(), PROXY)
            forwarded = recv_ws(r.ws, "INVITE ")
            self.assertNotIn(original_via, forwarded)
            self.assertNotIn(original_via.split("branch=")[1].split(";")[0], forwarded)
            self.assertNotIn("127.0.0.1:5090", " ".join(sip.fields(forwarded, "Via")))
            self.assertEqual(sip.fields(forwarded, "Contact"), ["<sip:m-alice@127.0.0.1:5060>"])
            reply = response(forwarded)
            r.ws.send(reply)
            received, _ = recv_udp(pbx)
            while received.startswith("SIP/2.0 100 "):
                received, _ = recv_udp(pbx)
            self.assertTrue(received.startswith("SIP/2.0 200 "))
            self.assertEqual(sip.fields(received, "Via"), [original_via])
            self.assertEqual(sip.fields(received, "Contact"), ["<sip:m-alice.blue@127.0.0.1:5060>"])
            routes = list(reversed(sip.fields(received, "Record-Route")))
            self.assertTrue(routes)
            common = dict(call_id=sip.fields(invite, "Call-ID")[0], from_value=sip.fields(invite, "From")[0], to_value=sip.fields(reply, "To")[0], routes=routes)
            for method in ("ACK", "BYE"):
                sent = inbound_request(method, seq=2 if method == "BYE" else 1, **common)
                via = sip.fields(sent, "Via")[0]
                pbx.sendto(sent.encode(), PROXY)
                got = recv_ws(r.ws, method + " ")
                self.assertNotIn(via.split("branch=")[1].split(";")[0], got)
                self.assertNotIn("127.0.0.1:5090", " ".join(sip.fields(got, "Via")))
                if method == "BYE":
                    r.ws.send(sip.pbx_reply(got, 200).decode())
                    final, _ = recv_udp(pbx)
                    self.assertTrue(final.startswith("SIP/2.0 200 "))
                    self.assertEqual(sip.fields(final, "Via"), [via])

    def test_topology_rejects_ambiguous_contact_before_publishing_dialog(self):
        with Router(topology=True) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            r.confirm(pbx, reg, peer)
            original = inbound_request()
            for extra in ("Contact: <sip:other@host.invalid>\r\n",
                          "m: <sip:other@host.invalid>\r\n"):
                pbx.sendto(original.replace("Content-Length:", extra + "Content-Length:").encode(), PROXY)
                self.assertTrue(recv_udp(pbx)[0].startswith("SIP/2.0 400 "))
                feature.quiet(r.ws.sock)
            pbx.sendto(original.encode(), PROXY)
            forwarded = recv_ws(r.ws, "INVITE ")
            self.assertEqual(sip.fields(forwarded, "Contact"), ["<sip:m-alice@127.0.0.1:5060>"])

    def test_topology_rejects_multiple_vias(self):
        with Router(topology=True) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            r.confirm(pbx, reg, peer)
            invite = inbound_request().replace("\r\nFrom:", "\r\nVia: SIP/2.0/UDP other.invalid;branch=z9hG4bKother\r\nFrom:")
            pbx.sendto(invite.encode(), PROXY)
            answer, _ = recv_udp(pbx)
            self.assertTrue(answer.startswith("SIP/2.0 400 "))
            feature.quiet(r.ws.sock)

    def test_two_tenants_concurrent_digest_and_inbound(self):
        from tenants import probe
        alice_password, bob_password = secrets.token_hex(16), secrets.token_hex(16)
        bob_token = sip.synthetic_token()
        probe.PASSWORDS.update({"m-alice.blue": alice_password, "m-bob.green": bob_password})
        with Router(credentials=lambda: alice_password, second=(bob_token, bob_password),
                    parking=True, topology=True, management=True, failover=True) as r, udp() as pbx:
            bob = r.client()
            for ws, user, token in ((r.ws, "m-alice", bob_token), (bob, "m-bob", sip.TOKEN)):
                ws.send(probe.registration(user, token, 10))
                recv_ws(ws, "SIP/2.0 403 ")
                assert_quiet(pbx)
            r.ws.send(probe.registration("m-alice", sip.TOKEN))
            bob.send(probe.registration("m-bob", bob_token))
            pending = {}
            for _ in range(2):
                first, peer = recv_udp(pbx, "REGISTER")
                contact = sip.fields(first, "Contact")[0]
                username = "m-bob.green" if "m-bob.green" in contact else "m-alice.blue"
                nonce = secrets.token_hex(16)
                pending[sip.fields(first, "Call-ID")[0]] = (first, username, nonce)
                challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
                pbx.sendto(sip.pbx_reply(first, 401, challenge), peer)
            for _ in range(2):
                retry, peer = recv_udp(pbx, "REGISTER")
                first, username, nonce = pending[sip.fields(retry, "Call-ID")[0]]
                probe.verify_retry(first, retry, username, nonce)
                contact = sip.fields(retry, "Contact")[0]
                pbx.sendto(sip.pbx_reply(retry, 200, "Expires: 60\r\nContact: " + contact + "\r\n"), peer)
            recv_ws(r.ws, "SIP/2.0 200 ")
            recv_ws(bob, "SIP/2.0 200 ")
            bob.send(feature.subscribe())
            recv_ws(bob, "SIP/2.0 403 ")
            probe.invite(pbx, 5060, "m-alice.blue", r.ws, bob)
            probe.invite(pbx, 5060, "m-bob.green", bob, r.ws)
            for ws, user in ((r.ws, "m-alice"), (bob, "m-bob")):
                invite = sip.request("INVITE", 2, target="sip:100@local.sip").replace("m-alice", user)
                ws.send(invite)
                forwarded, peer = recv_udp(pbx, "INVITE")
                self.assertEqual(sip.fields(forwarded, "Contact"), [f"<sip:{user}@127.0.0.1:5060>"])
                pbx.sendto(response(forwarded).encode(), peer)
                received = recv_ws(ws, "SIP/2.0 200 ")
                self.assertEqual(sip.fields(received, "Contact"), [f"<sip:{user}@127.0.0.1:5060>"])
            for target in ("m-alice.green", "m-bob.blue"):
                pbx.sendto(inbound_request().replace("m-alice.blue", target).encode(), PROXY)
                reply, _ = recv_udp(pbx)
                self.assertTrue(reply.startswith("SIP/2.0 403 "))
                probe.quiet(r.ws)
                probe.quiet(bob)

    def test_digest_challenge_register_and_invite(self):
        password = secrets.token_hex(16)
        calls = []
        def credentials():
            calls.append(1)
            return password
        with Router(credentials=credentials) as r, udp() as pbx:
            request, peer = r.register(pbx, seq=7)
            nonce = secrets.token_hex(16)
            challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
            pbx.sendto(sip.pbx_reply(request, 401, challenge), peer)
            retry, peer = recv_udp(pbx, "REGISTER")
            self.assertEqual(sip.fields(retry, "CSeq"), ["8 REGISTER"])
            auth = sip.fields(retry, "Authorization")
            self.assertEqual(len(auth), 1)
            values = {m.group(1): m.group(2) or m.group(3) for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^, ]+))', auth[0])}
            h = lambda s: hashlib.sha256(s.encode()).hexdigest()
            expected = h(f'{h("m-alice.blue:pbx.invalid:" + password)}:{nonce}:00000001:{values["cnonce"]}:auth:{h("REGISTER:sip:local.sip")}')
            self.assertEqual(values.get("response"), expected)
            self.assertEqual(values.get("nonce"), nonce)
            self.assertNotIn(password, retry)
            self.assertNotIn(sip.TOKEN, retry)
            self.assertFalse(sip.fields(retry, "X-authorization-jwt"))
            self.assertFalse(sip.fields(retry, "Proxy-Authorization"))
            self.assertEqual(len(calls), 1)
            contact = sip.fields(retry, "Contact")[0].replace("expires=60", "expires=59")
            pbx.sendto(sip.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
            reply = recv_ws(r.ws, "SIP/2.0 200 ")
            self.assertEqual(sip.fields(reply, "Contact"), ["<sip:m-alice@browser.invalid;transport=ws>;expires=59"])
            self.assertEqual(sip.fields(reply, "CSeq"), ["7 REGISTER"])
            self.assertNotIn(nonce, reply)
            self.assertNotIn(password, reply)
            self.assertFalse(sip.fields(reply, "WWW-Authenticate"))
            pbx.sendto(inbound_request().encode(), PROXY)
            forwarded = recv_ws(r.ws, "INVITE ")
            self.assertNotIn(password, forwarded)
            r.log.flush()
            r.log.seek(0)
            self.assertNotIn(password.encode(), r.log.read())

    def test_digest_fetches_active_credentials_per_challenge(self):
        passwords = [secrets.token_hex(16), secrets.token_hex(16)]
        fetched = []
        def credentials():
            result = passwords[len(fetched)]
            fetched.append(result)
            return result
        with Router(credentials=credentials) as r, udp() as pbx:
            for password in passwords:
                request, peer = r.register(pbx)
                nonce = secrets.token_hex(16)
                challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
                pbx.sendto(sip.pbx_reply(request, 401, challenge), peer)
                retry, peer = recv_udp(pbx, "REGISTER")
                auth = sip.fields(retry, "Authorization")[0]
                values = {m.group(1): m.group(2) or m.group(3) for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^, ]+))', auth)}
                h = lambda value: hashlib.sha256(value.encode()).hexdigest()
                expected = h(f'{h("m-alice.blue:pbx.invalid:" + password)}:{nonce}:00000001:{values["cnonce"]}:auth:{h("REGISTER:sip:local.sip")}')
                self.assertEqual(values["response"], expected)
                contact = sip.fields(retry, "Contact")[0]
                pbx.sendto(sip.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
                recv_ws(r.ws, "SIP/2.0 200 ")
        self.assertEqual(len(fetched), 2)

    def test_digest_unconfirmed_contact_cannot_bind(self):
        with Router(credentials=lambda: "synthetic") as r, udp() as pbx:
            request, peer = r.register(pbx)
            nonce = secrets.token_hex(16)
            challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
            pbx.sendto(sip.pbx_reply(request, 401, challenge), peer)
            retry, peer = recv_udp(pbx, "REGISTER")
            pbx.sendto(sip.pbx_reply(retry, 200, "Expires: 60\r\nContact: <sip:wrong@invalid>;expires=60\r\n"), peer)
            pbx.sendto(inbound_request().encode(), PROXY)
            answer, _ = recv_udp(pbx)
            self.assertTrue(answer.startswith("SIP/2.0 480 "))

    def test_digest_rejects_second_challenge(self):
        with Router(credentials=lambda: "synthetic") as r, udp() as pbx:
            request, peer = r.register(pbx)
            nonce = secrets.token_hex(16)
            challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
            pbx.sendto(sip.pbx_reply(request, 401, challenge), peer)
            retry, peer = recv_udp(pbx, "REGISTER")
            pbx.sendto(sip.pbx_reply(retry, 401, challenge), peer)
            reply = recv_ws(r.ws, "SIP/2.0 403 ")
            self.assertNotIn(nonce, reply)
            assert_quiet(pbx)

    def test_digest_credentials_denied(self):
        with Router(credentials=lambda: None) as r, udp() as pbx:
            request, peer = r.register(pbx)
            nonce = secrets.token_hex(16)
            challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
            pbx.sendto(sip.pbx_reply(request, 401, challenge), peer)
            reply = recv_ws(r.ws, "SIP/2.0 403 ")
            self.assertNotIn(nonce, reply)
            assert_quiet(pbx)

    def test_offline_park_rejected_registration_does_not_resume(self):
        self.unclaimed(403)

    def test_offline_park_wrong_wake_does_not_resume(self):
        self.unclaimed(200)

    def unclaimed(self, status):
        with Router(parking=True) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            r.confirm(pbx, reg, peer)
            r.ws.close()
            time.sleep(0.3)
            invite = inbound_request()
            call_id = sip.fields(invite, "Call-ID")[0]
            pbx.sendto(invite.encode(), PROXY)
            while not recv_udp(pbx)[0].startswith("SIP/2.0 180 "):
                pass
            replacement = r.client()
            deadline = time.monotonic() + 2
            while not r.http.wakes and time.monotonic() < deadline:
                time.sleep(0.01)
            token = r.http.tokens[call_id] if status == 403 else secrets.token_hex(16)
            reg, peer = r.register(pbx, ws=replacement, seq=2, wake=token)
            r.confirm(pbx, reg, peer, ws=replacement, status=status)
            pbx.settimeout(8)
            while not pbx.recvfrom(65535)[0].startswith(b"SIP/2.0 480 "):
                pass
            feature.quiet(replacement.sock)

    def test_offline_park_resumes_on_confirmed_replacement_flow(self):
        self.park_resumes(False)

    def test_topology_park_resumes_on_confirmed_replacement_flow(self):
        self.park_resumes(True)

    def test_two_tenant_topology_park_resumes_after_digest(self):
        self.park_resumes(True, digest=True)

    def park_resumes(self, topology, digest=False):
        from tenants import probe
        password = secrets.token_hex(16)
        probe.PASSWORDS["m-alice.blue"] = password
        second = (sip.synthetic_token(), secrets.token_hex(16)) if digest else None
        with Router(parking=True, topology=topology, credentials=lambda: password, second=second) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            r.confirm(pbx, reg, peer)
            r.ws.close()
            time.sleep(0.3)
            invite = inbound_request()
            call_id = sip.fields(invite, "Call-ID")[0]
            pbx.sendto(invite.encode(), PROXY)
            while not recv_udp(pbx)[0].startswith("SIP/2.0 180 "):
                pass
            deadline = time.monotonic() + 2
            while not r.http.wakes and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(r.http.wakes, [("alice-blue-browser", call_id)])
            replacement = r.client()
            reg, peer = r.register(pbx, ws=replacement, seq=2, wake=r.http.tokens[call_id])
            if digest:
                nonce = secrets.token_hex(16)
                challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
                pbx.sendto(sip.pbx_reply(reg, 401, challenge), peer)
                retry, peer = recv_udp(pbx, "REGISTER")
                probe.verify_retry(reg, retry, "m-alice.blue", nonce)
                contact = sip.fields(retry, "Contact")[0]
                pbx.sendto(sip.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
                recv_ws(replacement, "SIP/2.0 200 ")
            else:
                r.confirm(pbx, reg, peer, ws=replacement)
            # Wait past the five-second registration recheck.
            replacement.sock.settimeout(8)
            forwarded = recv_ws(replacement, "INVITE ")
            self.assertEqual(sip.fields(forwarded, "Call-ID"), [call_id])
            if topology:
                self.assertEqual(sip.fields(forwarded, "Contact"), ["<sip:m-alice@127.0.0.1:5060>"])
                self.assertTrue(any("127.0.0.8:5060" in via for via in sip.fields(forwarded, "Via")))
            replacement.send(response(forwarded))
            while not recv_udp(pbx)[0].startswith("SIP/2.0 200 "):
                pass
            feature.quiet(replacement.sock)

    def test_offline_park_cancel_and_late_registration(self):
        self.cancel_parked(False)

    def test_cancel_during_recheck_fences_resume(self):
        self.cancel_parked(True)

    def cancel_parked(self, racing):
        with Router(parking=True, barrier=racing) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            r.confirm(pbx, reg, peer)
            r.ws.close()
            time.sleep(0.3)
            invite = inbound_request()
            call_id = sip.fields(invite, "Call-ID")[0]
            pbx.sendto(invite.encode(), PROXY)
            ringing, _ = recv_udp(pbx)
            while not ringing.startswith("SIP/2.0 180 "):
                ringing, _ = recv_udp(pbx)
            pbx.sendto(invite.encode(), PROXY)
            duplicate, _ = recv_udp(pbx)
            self.assertEqual(duplicate, ringing)
            deadline = time.monotonic() + 2
            while not r.http.wakes and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(r.http.wakes, [("alice-blue-browser", call_id)])
            if racing:
                other = r.client()
                reg, peer = r.register(pbx, ws=other, seq=2, wake=r.http.tokens[call_id])
                r.confirm(pbx, reg, peer, ws=other)
                self.assertTrue(r.http.selected.wait(8))
            cancel = invite.replace("INVITE ", "CANCEL ").replace("CSeq: 1 INVITE", "CSeq: 1 CANCEL")
            pbx.sendto(cancel.encode(), PROXY)
            results = set()
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and results != {"200 CANCEL", "487 INVITE"}:
                try:
                    message, _ = recv_udp(pbx)
                except socket.timeout:
                    self.fail(f"cancel replies {results}, cancellation signalled={r.http.release.is_set()}")
                status = message.split(" ", 2)[1]
                method = sip.fields(message, "CSeq")[0].split()[1]
                if status in ("200", "487"):
                    results.add(status + " " + method)
            self.assertEqual(results, {"200 CANCEL", "487 INVITE"})
            if racing:
                self.assertTrue(r.http.release.is_set())
                time.sleep(0.5)
            else:
                other = r.client()
                reg, peer = r.register(pbx, ws=other, seq=2, wake=r.http.tokens[call_id])
                r.confirm(pbx, reg, peer, ws=other)
                time.sleep(5.3)
            feature.quiet(other.sock)
            self.assertEqual(r.http.wakes, [("alice-blue-browser", call_id)])

    def test_offline_park_timeout(self):
        with Router(parking=True) as r, udp() as pbx:
            reg, peer = r.register(pbx)
            r.confirm(pbx, reg, peer)
            r.ws.close()
            time.sleep(0.3)
            invite = inbound_request()
            call_id = sip.fields(invite, "Call-ID")[0]
            pbx.sendto(invite.encode(), PROXY)
            deadline = time.monotonic() + 8
            statuses = []
            while time.monotonic() < deadline:
                pbx.settimeout(max(0.1, deadline - time.monotonic()))
                message = pbx.recvfrom(65535)[0].decode()
                statuses.append(message.split(" ", 2)[1])
                if statuses[-1] == "480":
                    break
            self.assertIn("180", statuses)
            self.assertEqual(statuses[-1], "480")
            self.assertEqual(r.http.wakes, [("alice-blue-browser", call_id)])

    def test_feature_subscription_and_revision_fence(self):
        with Router() as r, udp() as pbx, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as notifier:
            notifier.bind((HOST, 5091))
            notifier.settimeout(3)
            r.ws.send(feature.subscribe())
            recv_ws(r.ws, "SIP/2.0 403 ")
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            request = feature.subscribe()
            r.ws.send(request)
            sent, peer = recv_udp(notifier, "SUBSCRIBE")
            self.assertEqual(sip.fields(sent, "X-Ksip-Service-Token"), [feature.SERVICE])
            self.assertEqual(sip.fields(sent, "X-Ksip-Tenant"), ["blue"])
            self.assertEqual(sip.fields(sent, "X-Ksip-User"), ["m-alice"])
            self.assertNotIn(sip.TOKEN, sent)
            self.assertNotIn("forged", sent)
            route = sip.fields(sent, "Record-Route")[0]
            answer = sip.pbx_reply(sent, 200, f"Contact: <sip:m-alice@{HOST}:5091>\r\nExpires: 60\r\nRecord-Route: {route}\r\n").replace(b";tag=pbx", b";tag=notifier")
            notifier.sendto(answer, peer)
            recv_ws(r.ws, "SIP/2.0 200 ")
            note = feature.notification(sent, route).replace("UDP notifier.invalid", "UDP 127.0.0.1:5091")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wrong:
                wrong.bind((HOST, 0))
                wrong.sendto(note.replace("127.0.0.1:5091", f"127.0.0.1:{wrong.getsockname()[1]}", 1).encode(), peer)
                feature.quiet(r.ws.sock)
            notifier.sendto(note.replace(";tag=client", ";tag=forged").encode(), peer)
            feature.quiet(r.ws.sock)
            notifier.sendto(note.replace("id=features", "id=other").encode(), peer)
            feature.quiet(r.ws.sock)
            notifier.sendto(note.encode(), peer)
            incoming = recv_ws(r.ws, "NOTIFY ")
            self.assertNotIn(feature.SERVICE, incoming)
            r.ws.send(sip.pbx_reply(incoming, 200).decode())
            while True:
                result = notifier.recvfrom(65535)[0]
                if result.startswith(b"SIP/2.0 200 "):
                    break
                self.assertTrue(result.startswith(b"SIP/2.0 100 "), result.split(b"\\r\\n", 1)[0])
            stale = feature.notification(sent, route, seq=1).replace("UDP notifier.invalid", "UDP 127.0.0.1:5091")
            notifier.sendto(stale.encode(), peer)
            feature.quiet(r.ws.sock)
            r.log.flush()
            r.log.seek(0)
            output = r.log.read()
            for secret in (sip.TOKEN, sip.BAD_TOKEN, sip.BASIC, feature.SERVICE):
                self.assertNotIn(secret.encode(), output)
            registration, peer2 = r.register(pbx, seq=2)
            r.confirm(pbx, registration, peer2)
            notifier.sendto(feature.notification(sent, route, seq=2).encode(), peer)
            feature.quiet(r.ws.sock)

    def test_feature_failover_status_and_timeout(self):
        for status in (408, 500, 503, None):
            with self.subTest(status=status), Router(failover=True) as r, udp() as pbx, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as primary, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as backup:
                primary.bind((HOST, 5091))
                backup.bind((HOST, 5093))
                registration, peer = r.register(pbx)
                r.confirm(pbx, registration, peer)
                r.ws.send(feature.subscribe())
                first, peer = recv_udp(primary, "SUBSCRIBE")
                start = time.monotonic()
                if status:
                    primary.sendto(sip.pbx_reply(first, status), peer)
                second, backup_peer = recv_udp(backup, "SUBSCRIBE")
                if status is None:
                    self.assertGreater(time.monotonic() - start, 1.8)
                self.assertNotEqual(sip.fields(first, "Via")[0], sip.fields(second, "Via")[0])
                for header in ("Call-ID", "CSeq", "From", "To", "X-Ksip-Service-Token", "X-Ksip-Tenant", "X-Ksip-User"):
                    self.assertEqual(sip.fields(first, header), sip.fields(second, header), header)
                route = sip.fields(second, "Record-Route")[0]
                answer = sip.pbx_reply(second, 200, f"Contact: <sip:m-alice@{HOST}:5093>\r\nExpires: 60\r\nRecord-Route: {route}\r\n").replace(b";tag=pbx", b";tag=notifier")
                primary.sendto(sip.pbx_reply(first, 200), peer)
                primary.sendto(answer, backup_peer)
                assert_no_final_or_request(r.ws)
                backup.sendto(answer, backup_peer)
                recv_ws(r.ws, "SIP/2.0 200 ")
                note = feature.notification(second, route).replace("UDP notifier.invalid", "UDP 127.0.0.1:5093")
                primary.sendto(note.encode(), peer)
                feature.quiet(r.ws.sock)
                backup.sendto(note.replace("127.0.0.1:5093", "127.0.0.1:5091", 1).encode(), backup_peer)
                feature.quiet(r.ws.sock)
                backup.sendto(note.encode(), backup_peer)
                incoming = recv_ws(r.ws, "NOTIFY ")
                r.ws.send(sip.pbx_reply(incoming, 200).decode())
                result, _ = recv_udp(backup)
                while result.startswith("SIP/2.0 100 "):
                    result, _ = recv_udp(backup)
                self.assertTrue(result.startswith("SIP/2.0 200 "))

    def test_feature_denial_and_disabled_do_not_retry(self):
        for enabled, status in ((True, 403), (False, 503)):
            with self.subTest(enabled=enabled), Router(failover=enabled) as r, udp() as pbx, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as primary, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as backup:
                primary.bind((HOST, 5091))
                backup.bind((HOST, 5093))
                registration, peer = r.register(pbx)
                r.confirm(pbx, registration, peer)
                r.ws.send(feature.subscribe())
                sent, peer = recv_udp(primary, "SUBSCRIBE")
                primary.sendto(sip.pbx_reply(sent, status), peer)
                recv_ws(r.ws, f"SIP/2.0 {status if enabled else 500} ")
                assert_quiet(backup)

    def test_feature_failover_rechecks_registration_revision(self):
        with Router(failover=True) as r, udp() as pbx, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as primary, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as backup:
            primary.bind((HOST, 5091))
            backup.bind((HOST, 5093))
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            r.ws.send(feature.subscribe())
            sent, peer = recv_udp(primary, "SUBSCRIBE")
            registration, reg_peer = r.register(pbx, seq=2)
            r.confirm(pbx, registration, reg_peer)
            primary.sendto(sip.pbx_reply(sent, 503), peer)
            recv_ws(r.ws, "SIP/2.0 500 ")
            assert_quiet(backup)

    def test_load_context_releases_upstream_and_has_live_master(self):
        with registered_client() as (ws, pid):
            os.kill(pid, 0)
            children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            self.assertGreaterEqual(len(children), 3, "PID must own the worker tree")
            with udp():
                self.assertGreater(pid, 0)
            ws.send(sip.request("INVITE", 2, target="sip:999@local.sip"))
            recv_ws(ws, "SIP/2.0 403 ")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_authentication_and_identity_denials(self):
        with Router() as r, udp() as pbx:
            for message in (
                sip.request("REGISTER", 1, token=sip.BAD_TOKEN),
                sip.request("REGISTER", 2).replace("m-alice@local.sip", "m-bob@local.sip"),
                sip.request("REGISTER", 3).replace(f"X-authorization-jwt: {sip.TOKEN}\r\n", ""),
                sip.request("REGISTER", 4).replace("Content-Length: 0", f"X-authorization-jwt: {sip.TOKEN}\r\nContent-Length: 0"),
            ):
                r.ws.send(message)
                recv_ws(r.ws, "SIP/2.0 403 ")
                assert_quiet(pbx)
            r.ws.send(sip.request("INVITE", 10, target="sip:100@local.sip"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)

    def test_binding_requires_upstream_success(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.ws.send(sip.request("INVITE", 2, target="sip:100@local.sip"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)
            r.confirm(pbx, registration, peer, status=403)
            r.ws.send(sip.request("INVITE", 3, target="sip:100@local.sip"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)

    def test_flow_ownership_and_target_denials(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            outsider = r.client()
            outsider.send(sip.request("INVITE", 2, target="sip:100@local.sip"))
            recv_ws(outsider, "SIP/2.0 403 ")
            for message in (
                sip.request("INVITE", 3, target="sip:999@local.sip"),
                sip.request("INVITE", 4, target="sip:100@local.sip").replace("m-alice@local.sip", "m-bob@local.sip"),
                sip.request("INVITE", 5, target="sip:100@elsewhere.invalid"),
                sip.request("INVITE", 6, target="sip:100@local.sip").replace("Max-Forwards: 70", "Route: <sip:127.0.0.1:5090;lr>\r\nMax-Forwards: 70"),
            ):
                r.ws.send(message)
                recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)

    def test_registration_expiration_and_removal(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx, expires=1)
            r.confirm(pbx, registration, peer, expires=1)
            time.sleep(1.1)
            r.ws.send(sip.request("INVITE", 2, target="sip:100@local.sip"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            registration, peer = r.register(pbx, expires=0, seq=3)
            r.confirm(pbx, registration, peer, expires=0)
            r.ws.send(sip.request("INVITE", 4, target="sip:100@local.sip"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)

    def test_dialog_control_methods_and_denials(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            invite = sip.request("INVITE", 2, target="sip:100@local.sip")
            r.ws.send(invite)
            forwarded, peer = recv_udp(pbx, "INVITE")
            pbx.sendto(response(forwarded).encode(), peer)
            answer = recv_ws(r.ws, "SIP/2.0 200 ")
            r.ws.send(ws_dialog_request("ACK", invite, answer))
            recv_udp(pbx, "ACK")
            for seq, method in enumerate(("INVITE", "UPDATE", "REFER"), 3):
                request = ws_dialog_request(method, invite, answer).replace(f"CSeq: 2 {method}", f"CSeq: {seq} {method}")
                if method == "REFER":
                    request = request.replace("Content-Length: 0", "Refer-To: <sip:100@local.sip>\r\nContent-Length: 0")
                r.ws.send(request)
                sent, peer = recv_udp(pbx, method)
                pbx.sendto(sip.pbx_reply(sent, 200), peer)
                recv_ws(r.ws, "SIP/2.0 200 ")
                if method == "INVITE":
                    ack = ws_dialog_request("ACK", invite, answer).replace("CSeq: 2 ACK", f"CSeq: {seq} ACK")
                    r.ws.send(ack)
                    recv_udp(pbx, "ACK")
            bad = ws_dialog_request("REFER", invite, answer).replace("Content-Length: 0", "Refer-To: <sip:999@local.sip>\r\nContent-Length: 0")
            r.ws.send(bad)
            recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)

    def test_outbound_allowed_dialog(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            invite = sip.request("INVITE", 2, target="sip:100@local.sip")
            r.ws.send(invite)
            forwarded, peer = recv_udp(pbx, "INVITE")
            self.assertFalse(sip.fields(forwarded, "X-authorization-jwt"))
            reply = response(forwarded)
            pbx.sendto(reply.encode(), peer)
            received = recv_ws(r.ws, "SIP/2.0 200 ")
            ack = ws_dialog_request("ACK", invite, received)
            r.ws.send(ack)
            recv_udp(pbx, "ACK")
            r.ws.send(ws_dialog_request("BYE", invite, received).replace("CSeq: 2 BYE", "CSeq: 3 BYE"))
            bye, peer = recv_udp(pbx, "BYE")
            pbx.sendto(sip.pbx_reply(bye, 200), peer)
            recv_ws(r.ws, "SIP/2.0 200 ")

    def inbound_dialog(self, ws_hangs_up):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            invite = inbound_request()
            pbx.sendto(invite.encode(), PROXY)
            forwarded = recv_ws(r.ws, "INVITE ")
            reply = response(forwarded)
            r.ws.send(reply)
            received, _ = recv_udp(pbx)
            while received.startswith("SIP/2.0 100 "):
                received, _ = recv_udp(pbx)
            self.assertTrue(received.startswith("SIP/2.0 200 "))
            routes = list(reversed(sip.fields(received, "Record-Route")))
            common = dict(call_id=sip.fields(invite, "Call-ID")[0], from_value=sip.fields(invite, "From")[0], to_value=sip.fields(reply, "To")[0], routes=routes)
            pbx.sendto(inbound_request("ACK", **common).encode(), PROXY)
            recv_ws(r.ws, "ACK ")
            if ws_hangs_up:
                r.ws.send(ws_dialog_request("BYE", forwarded, reply, reverse=True))
                bye, peer = recv_udp(pbx, "BYE")
                pbx.sendto(sip.pbx_reply(bye, 200), peer)
                recv_ws(r.ws, "SIP/2.0 200 ")
            else:
                pbx.sendto(inbound_request("BYE", seq=2, **common).encode(), PROXY)
                bye = recv_ws(r.ws, "BYE ")
                r.ws.send(sip.pbx_reply(bye, 200).decode())
                received, _ = recv_udp(pbx)
                self.assertTrue(received.startswith("SIP/2.0 200 "))

    def test_inbound_upstream_bye(self):
        self.inbound_dialog(False)

    def test_inbound_ws_bye(self):
        self.inbound_dialog(True)

    def test_stale_upstream_success_cannot_replace_newer_binding(self):
        with Router() as r, udp() as pbx:
            first, first_peer = r.register(pbx)
            newest = r.client()
            second, second_peer = r.register(pbx, ws=newest, seq=2)
            r.confirm(pbx, second, second_peer, ws=newest)
            r.confirm(pbx, first, first_peer)
            r.ws.send(sip.request("INVITE", 3, target="sip:100@local.sip"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            newest.send(sip.request("INVITE", 4, target="sip:100@local.sip"))
            forwarded, peer = recv_udp(pbx, "INVITE")
            pbx.sendto(sip.pbx_reply(forwarded, 488), peer)
            recv_ws(newest, "SIP/2.0 488 ")

    def test_stale_registration_cseq_is_rejected(self):
        with Router() as r, udp() as pbx:
            call_id = secrets.token_hex(8)
            first, peer = r.register(pbx, call_id=call_id, seq=4)
            r.confirm(pbx, first, peer)
            r.ws.send(sip.request("REGISTER", 3, call_id=call_id))
            recv_ws(r.ws, "SIP/2.0 400 ")
            assert_quiet(pbx)

    def test_disconnected_registration_is_not_routable(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            r.ws.close()
            # Allow the kernel TCP-close notification to reach the worker.
            time.sleep(0.15)
            pbx.sendto(inbound_request().encode(), PROXY)
            reply, _ = recv_udp(pbx)
            self.assertTrue(reply.startswith("SIP/2.0 480 "))

    def test_dialog_cannot_be_hijacked_by_other_flow_or_wrong_tags(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            invite = inbound_request()
            pbx.sendto(invite.encode(), PROXY)
            forwarded = recv_ws(r.ws, "INVITE ")
            reply = response(forwarded)
            r.ws.send(reply)
            received, _ = recv_udp(pbx)
            while received.startswith("SIP/2.0 100 "):
                received, _ = recv_udp(pbx)
            bye = ws_dialog_request("BYE", forwarded, reply, reverse=True)
            outsider = r.client()
            outsider.send(bye)
            recv_ws(outsider, "SIP/2.0 403 ")
            r.ws.send(bye.replace(";tag=pbx", ";tag=forged"))
            recv_ws(r.ws, "SIP/2.0 403 ")
            assert_quiet(pbx)
            # A denial must leave the actual dialog usable.
            r.ws.send(bye)
            forwarded_bye, peer = recv_udp(pbx, "BYE")
            pbx.sendto(sip.pbx_reply(forwarded_bye, 200), peer)
            recv_ws(r.ws, "SIP/2.0 200 ")

    def test_udp_ingress_must_be_exact_trusted_socket(self):
        with Router() as r, udp() as pbx, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as attacker:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            attacker.bind((HOST, 0))
            attacker.settimeout(2)
            attacker.sendto(inbound_request().encode(), PROXY)
            reply, _ = attacker.recvfrom(65535)
            self.assertTrue(reply.startswith(b"SIP/2.0 403 "))
            assert_quiet(pbx)

    def test_cancel_and_negative_final_ack(self):
        with Router() as r, udp() as pbx:
            registration, peer = r.register(pbx)
            r.confirm(pbx, registration, peer)
            invite = sip.request("INVITE", 2, target="sip:100@local.sip")
            r.ws.send(invite)
            forwarded, peer = recv_udp(pbx, "INVITE")
            pbx.sendto(sip.pbx_reply(forwarded, 180), peer)
            recv_ws(r.ws, "SIP/2.0 180 ")
            cancel = invite.replace("INVITE ", "CANCEL ").replace("CSeq: 2 INVITE", "CSeq: 2 CANCEL")
            r.ws.send(cancel)
            forwarded_cancel, cancel_peer = recv_udp(pbx, "CANCEL")
            pbx.sendto(sip.pbx_reply(forwarded_cancel, 200), cancel_peer)
            recv_ws(r.ws, "SIP/2.0 200 ")
            pbx.sendto(sip.pbx_reply(forwarded, 487), peer)
            recv_ws(r.ws, "SIP/2.0 487 ")
            # tm generates the downstream transaction ACK itself.
            recv_udp(pbx, "ACK")
            ack = invite.replace("INVITE ", "ACK ").replace("CSeq: 2 INVITE", "CSeq: 2 ACK").replace("To: <sip:100@local.sip>", "To: <sip:100@local.sip>;tag=pbx")
            r.ws.send(ack)
            assert_quiet(pbx)


if __name__ == "__main__":
    unittest.main(verbosity=2)




