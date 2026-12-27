"""Internal synthetic service. No request logging, proxying or external fetches."""
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import re
import socketserver
import ssl
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

denied = "--deny" in sys.argv
counts = Counter()
committed = {}
lock = threading.Lock()
release = threading.Event()
started = time.monotonic()
token = "" if denied else Path("/http/token").read_text().strip()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(4)
        self.counted = False
        super().setup()

    def log_message(self, *_):
        pass

    def reply(self, code, data=b"", location=None):
        body = data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain" if isinstance(data, bytes) else "application/json")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass  # A timed-out or cancelled guest may already be gone.

    def control(self, path):
        if self.client_address[0] != "172.29.77.30":
            return self.reply(403)
        if path == "/release" and self.command == "POST":
            release.set()
            return self.reply(204)
        if path == "/reset" and self.command == "POST":
            with lock:
                counts.clear()
                committed.clear()
                release.clear()
            return self.reply(204)
        if path != "/counts" or self.command != "GET":
            return self.reply(404)
        with lock:
            snapshot = dict(counts, effects=len(committed), elapsed_ms=int((time.monotonic()-started)*1000))
        self.reply(200, snapshot)

    def dispatch(self):
        url = urlsplit(self.path)
        path = url.path
        if self.server.server_port == 9090:
            return self.control(path)
        with lock:
            # Ignore readiness probes, failed handshakes and control traffic.
            if not self.counted:
                counts["connections"] += 1
                self.counted = True
            counts["requests"] += 1
        if denied:
            return self.reply(403)
        if self.command == "POST":
            if path != "/v1/reservations":
                return self.reply(404)
            key = self.headers.get("Idempotency-Key", "")
            size = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", key) or not re.fullmatch(r"[0-9]{1,5}", size):
                return self.reply(400)
            if int(size) > 4096:
                return self.reply(413)
            body = self.rfile.read(int(size))
            if len(body) != int(size):
                return self.reply(400)
            with lock:
                counts["writes"] += 1
                if key not in committed and len(committed) >= 1024:
                    status = 503
                elif key in committed and committed[key] != body:
                    status = 409
                else:
                    committed[key] = body
                    status = 200
            if status == 200 and (key == "commit-drop" or self.headers.get("X-Lab-Commit-Drop") == "1"):
                self.close_connection = True
                return
            return self.reply(status, {"committed": status == 200})
        if path.startswith("/v1/reservations/"):
            with lock:
                found = path.removeprefix("/v1/reservations/") in committed
            return self.reply(200 if found else 404, {"committed": found})
        if path == "/authenticated":
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + token).encode()):
                return self.reply(401)
            return self.reply(200, b"allow")
        if path == "/allow":
            return self.reply(200, b"allow")
        if path in ("/v1/customers/alice", "/v1/customers/blocked"):
            ok = path.endswith("/alice")
            return self.reply(200, {"verified": ok, "balance": "100.00" if ok else "0.00",
                                    "routing_group": "primary" if ok else "denied"})
        if path in ("/slow", "/v1/slow"):
            delay = parse_qs(url.query).get("delay_ms", ["2000"])[0]
            if not re.fullmatch("[0-9]{1,4}", delay) or int(delay) > 5000:
                return self.reply(400)
            with lock:
                counts["slow"] += 1
            release.wait(int(delay) / 1000)
            return self.reply(200, b"allow")
        if path in ("/large", "/v1/oversize"):
            return self.reply(200, b"x" * 131072)
        if path in ("/redirect", "/v1/redirect"):
            return self.reply(302, location="http://denied.internal:8080/target")
        if path == "/drop":
            self.close_connection = True
            return
        self.reply(503 if path == "/v1/error" else 404)

    do_GET = dispatch
    do_POST = dispatch


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        with lock:
            counts["echo"] += 1
        try:
            for _ in range(128):
                data = self.request.recv(1024)
                if not data:
                    break
                self.request.sendall(data)
        except OSError:
            return


def launch(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


launch(ThreadingHTTPServer(("", 9090), Handler))
if not denied:
    tls = ThreadingHTTPServer(("", 8443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/http/cert.pem", "/http/key.pem")
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
    launch(tls)
    launch(socketserver.ThreadingTCPServer(("", 9000), Echo))
ThreadingHTTPServer(("", 8080), Handler).serve_forever()
