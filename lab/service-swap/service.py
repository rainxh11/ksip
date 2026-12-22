"""One controlled, read-only HTTP route service; no guest-selected endpoints."""
import os
import socketserver
import time
from pathlib import Path
OUT = Path('/artifacts')

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        data = bytearray()
        while b'\r\n\r\n' not in data and len(data) <= 2048:
            chunk = self.request.recv(512)
            if not chunk: return
            data.extend(chunk)
        if not data.startswith(b'GET /route/100 HTTP/1.1\r\n'):
            return
        count = int((OUT / 'service-count').read_text()) if (OUT / 'service-count').exists() else 0
        count += 1
        (OUT / 'service-count').write_text(str(count), encoding='ascii')
        (OUT / 'service-entered').write_text('entered\n', encoding='ascii')
        started = time.monotonic()
        # Revocation must beat the host's two-second timeout (403, never 504).
        # Allow the test driver extra time to read that log and release the
        # already-cancelled HTTP response. The control still needs a live read.
        deadline = started + (6 if os.environ.get('LAB_MODE') == 'revoke' else 1.65)
        while time.monotonic() < deadline and not (OUT / 'service-release').exists():
            time.sleep(0.005)
        if not (OUT / 'service-release').exists() or not (OUT / 'generation-2').exists():
            return
        (OUT / 'hold-ms').write_text(str(int((time.monotonic() - started) * 1000)), encoding='ascii')
        try:
            self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nallow')
        except (BrokenPipeError, ConnectionResetError):
            if os.environ.get('LAB_MODE') != 'revoke':
                raise
class Server(socketserver.TCPServer):
    allow_reuse_address = True
with Server(('0.0.0.0', 8080), Handler) as server:
    (OUT / 'service-ready').write_text('ready\n', encoding='ascii')
    server.serve_forever(poll_interval=0.05)
