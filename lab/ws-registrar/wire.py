"""Isolated real-server WS/WSS and authenticated registrar wire tests."""
import base64
import hashlib
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import parse_http_list, parse_keqv_list

# The optional suites import this module for shared synthetic credentials.
sys.modules.setdefault("wire", sys.modules[__name__])

REALM = "sip.lab.invalid"
USER = "alice"
PASSWORD = secrets.token_hex(24)
CONTACT = "sip:alice@browser.invalid;transport=ws"
COUNTS = []

def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()

def reserve_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def receive_exact(sock, n):
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise AssertionError("connection closed")
        data += part
    return data

class WebSocket:
    def __init__(self, port, secure, cert):
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        if secure:
            sock = ssl.create_default_context(cafile=str(cert)).wrap_socket(sock, server_hostname="localhost")
        self.sock = sock
        self.secure = secure
        self.seq = 0
        self.call_id = secrets.token_hex(12) + "@lab.invalid"
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall((f"GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\n"
                      f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
                      "Sec-WebSocket-Protocol: sip\r\n\r\n").encode())
        header = b""
        while not header.endswith(b"\r\n\r\n"):
            header += receive_exact(sock, 1)
            assert len(header) < 8192
        assert header.startswith(b"HTTP/1.1 101 "), "upgrade rejected"
        assert b"sec-websocket-protocol: sip" in header.lower(), "missing SIP protocol"

    def send(self, text):
        data = text.encode()
        mask = os.urandom(4)
        length = len(data)
        prefix = bytes([0x81, 0x80 | length]) if length < 126 else bytes([0x81, 0xfe]) + struct.pack("!H", length)
        self.sock.sendall(prefix + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        first, second = receive_exact(self.sock, 2)
        assert first == 0x81 and not second & 0x80, "unexpected server frame"
        length = second & 127
        if length == 126:
            length = struct.unpack("!H", receive_exact(self.sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", receive_exact(self.sock, 8))[0]
        assert length <= 65535
        return receive_exact(self.sock, length).decode()

    def request(self, method="REGISTER", auth=None, to=USER, contact=CONTACT, via=None):
        self.seq += 1
        uri = "sip:health@localhost" if method == "OPTIONS" else f"sip:{REALM}"
        transport = via or ("WSS" if self.secure else "WS")
        extra = "" if contact is None or method != "REGISTER" else f"Contact: <{contact}>;expires=300\r\n"
        if auth:
            extra += f"Authorization: {auth}\r\n"
        return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/{transport} client.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
                f"From: <sip:{USER}@{REALM}>;tag=lab\r\nTo: <sip:{to}@{REALM}>\r\n"
                f"Call-ID: {self.call_id}\r\nCSeq: {self.seq} {method}\r\nMax-Forwards: 70\r\n"
                f"{extra}Content-Length: 0\r\n\r\n")

    def exchange(self, request, expected):
        self.send(request)
        result = self.recv()
        assert result.startswith(f"SIP/2.0 {expected} "), f"expected {expected}, got {result.splitlines()[0]}"
        return result

    def close(self):
        self.sock.close()

def challenge(ws, contact=CONTACT):
    text = ws.exchange(ws.request(contact=contact), 401)
    match = re.search(r"(?im)^WWW-Authenticate:\s*Digest\s+([^\r\n]+)", text)
    assert match, "missing Digest challenge"
    fields = parse_keqv_list(parse_http_list(match.group(1)))
    assert fields["realm"] == REALM and fields["algorithm"].lower() == "sha-256"
    return fields

def auth(fields, password=PASSWORD):
    uri = f"sip:{REALM}"
    nc = "00000001"
    cnonce = secrets.token_hex(16)
    result = sha(f'{sha(f"{USER}:{REALM}:{password}")}:{fields["nonce"]}:{nc}:{cnonce}:auth:{sha(f"REGISTER:{uri}")}')
    value = (f'Digest username="{USER}", realm="{REALM}", nonce="{fields["nonce"]}", '
             f'uri="{uri}", response="{result}", algorithm=SHA-256, qop=auth, nc={nc}, cnonce="{cnonce}"')
    if "opaque" in fields:
        value += f', opaque="{fields["opaque"]}"'
    return value

def case(name, fn):
    fn()
    COUNTS.append(name)
    print("PASS", name, flush=True)

def suite(port, secure, cert):
    label = "wss" if secure else "ws"
    a = WebSocket(port, secure, cert)
    b = WebSocket(port, secure, cert)
    try:
        case(label + "/options", lambda: a.exchange(a.request("OPTIONS"), 200))
        if secure:
            case(label + "/ws-via-over-wss", lambda: a.exchange(a.request("OPTIONS", via="WS"), 200))
        fields = challenge(a)
        case(label + "/bad-identity", lambda: a.exchange(a.request(to="mallory", auth=auth(fields)), 403))
        fields = challenge(a)
        case(label + "/wrong-flow", lambda: b.exchange(b.request(auth=auth(fields)), 403))
        fields = challenge(a)
        case(label + "/bad-password", lambda: a.exchange(a.request(auth=auth(fields, "incorrect")), 403))
        fields = challenge(a)
        result = a.exchange(a.request(auth=auth(fields)), 200)
        assert "browser.invalid" in result, "registered contact missing"
        COUNTS.append(label + "/register"); print("PASS", COUNTS[-1], flush=True)
        fields = challenge(a)
        result = a.exchange(a.request(auth=auth(fields)), 200)
        assert "browser.invalid" in result, "refreshed contact missing"
        COUNTS.append(label + "/refresh"); print("PASS", COUNTS[-1], flush=True)
        fields = challenge(b)
        case(label + "/contact-owned-by-another-flow", lambda: b.exchange(b.request(auth=auth(fields)), 403))
        a.close()
        # Same contact becomes registrable by the other flow after native disconnect cleanup.
        deadline = time.monotonic() + 3
        while True:
            fields = challenge(b)
            b.send(b.request(auth=auth(fields)))
            reply = b.recv()
            if reply.startswith("SIP/2.0 200 "):
                break
            assert reply.startswith("SIP/2.0 403 ") and time.monotonic() < deadline, "disconnect cleanup failed"
            time.sleep(0.05)
        COUNTS.append(label + "/disconnect-cleanup"); print("PASS", COUNTS[-1], flush=True)
        b.send(b.request("INVITE"))
        b.sock.settimeout(0.3)
        try:
            b.recv()
            raise AssertionError("unauthorized relay produced a response")
        except socket.timeout:
            pass
        finally:
            b.sock.settimeout(3)
        case(label + "/no-relay-listener-still-responsive", lambda: b.exchange(b.request("OPTIONS"), 200))
    finally:
        a.close()
        b.close()

def main():
    binary = Path(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="ksip-ws-wire-") as tmp:
        root = Path(tmp)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / "identity.key"),
                        "-out", str(root / "cert.pem"), "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment", "-addext", "extendedKeyUsage=serverAuth"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        calls_enabled = os.environ.get("KSIP_WS_CALLS") == "1"
        shutil.copyfile("artifacts/location.wasm" if calls_enabled else "artifacts/rust-production.wasm", root / "router.wasm")
        credentials = f"{USER}:{REALM}:{sha(f'{USER}:{REALM}:{PASSWORD}')}\n"
        if os.environ.get("KSIP_OUTBOUND_WIRE") == "1" or calls_enabled:
            import outbound
            credentials += outbound.credentials()
        (root / "users.ha1").write_text(credentials)
        udp, ws, wss = reserve_port(), reserve_port(), reserve_port()
        assert len({udp, ws, wss}) == 3
        (root / "server.toml").write_text(f"""[server]
listen='127.0.0.1:{udp}'
workers=1
queue_capacity=16
[routing]
component='router.wasm'
[application]
domain='{REALM}'
[registrar]
credentials='users.ha1'
nonce_ttl_seconds=30
advertised='127.0.0.1:{udp}'
[websocket]
ws_listen='127.0.0.1:{ws}'
wss_listen='127.0.0.1:{wss}'
certificate='cert.pem'
private_key='identity.key'
allowed_origins=['http://localhost:3000']
{("registrar_calls=true" if calls_enabled else "")}
""")
        server = subprocess.Popen([str(binary), "--config", str(root / "server.toml")], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 20
            while True:
                assert server.poll() is None, "server exited during startup"
                try:
                    probe = socket.create_connection(("127.0.0.1", ws), timeout=0.1)
                    probe.close()
                    break
                except OSError:
                    assert time.monotonic() < deadline, "server not ready"
                    time.sleep(0.05)
            if not calls_enabled:
                suite(ws, False, root / "cert.pem")
                suite(wss, True, root / "cert.pem")
                print(f"PASS {len(COUNTS)} real-server scenarios")
            if os.environ.get("KSIP_OUTBOUND_WIRE") == "1":
                outbound.suite(ws, False, root / "cert.pem")
                outbound.suite(wss, True, root / "cert.pem")
            if calls_enabled:
                import calls
                calls.suite(ws, False, root / "cert.pem")
                calls.suite(wss, True, root / "cert.pem")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            if server.returncode not in (0, -15):
                print("server exit:", server.returncode, file=sys.stderr)
                print(server.stderr.read().decode(errors="replace")[-2000:], file=sys.stderr)
                raise RuntimeError("unexpected server termination")

if __name__ == "__main__":
    main()
