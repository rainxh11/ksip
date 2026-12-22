"""Bounded WebSocket upgrades and WSS certificate validation; no SIP data."""
import socket
import ssl
import time

def check(port, secure):
    sock = socket.create_connection(('172.29.91.10', port), timeout=1)
    if secure:
        sock = ssl.create_default_context(cafile='/browser/ca.crt').wrap_socket(sock, server_hostname='ksip.lab.invalid')
    with sock:
        sock.settimeout(1)
        sock.sendall(b'GET /ws HTTP/1.1\r\nHost: ksip.lab.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\nOrigin: http://localhost:3000\r\n\r\n')
        data = b''
        while b'\r\n\r\n' not in data and len(data) < 4096:
            part = sock.recv(1024)
            if not part:
                break
            data += part
        if not data.startswith(b'HTTP/1.1 101 '):
            raise ValueError('WebSocket upgrade rejected')

deadline = time.monotonic() + 15
while True:
    try:
        check(8080, False)
        check(8443, True)
        print('WS/WSS upgrade and certificate readiness passed')
        break
    except (OSError, ValueError):
        if time.monotonic() >= deadline:
            raise SystemExit('WS/WSS readiness failed')
        time.sleep(.1)
