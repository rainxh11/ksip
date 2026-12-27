"""Real KSIP ingress/egress HEP checks; run only inside the isolated dev container."""
import contextlib
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, 'lab/ws-registrar')
from wire import WebSocket, reserve_port, sha
from check import decode, SENTINEL

HOST = '127.0.0.1'
BINARY = sys.argv[1]


def request(tag, transport):
    return (f'OPTIONS sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/{transport} client.invalid;branch=z9hG4bK{tag};rport\r\n'
            f'From: <sip:a@localhost>;tag=a\r\nTo: <sip:health@localhost>\r\nCall-ID: {tag}@lab.invalid\r\n'
            f'CSeq: 1 OPTIONS\r\nMax-Forwards: 10\r\nProxy-Authorization: {SENTINEL.decode()}\r\n'
            f'X-Secret: {SENTINEL.decode()}\r\nContent-Length: 0\r\n\r\n').encode()


def response(sock, pending=b''):
    while b'\r\n\r\n' not in pending:
        data = sock.recv(4096)
        assert data, 'SIP stream closed'
        pending += data
    message, pending = pending.split(b'\r\n\r\n', 1)
    assert message.startswith(b'SIP/2.0 200 '), message[:100]
    return pending


def check_records(collector, expected):
    records = []
    collector.settimeout(3)
    for _ in expected:
        records.append(decode(collector.recv(65535), expected_call=None))
    collector.settimeout(.35)
    try:
        extra = collector.recv(65535)
        raise AssertionError(f'unexpected extra HEP record ({len(extra)} bytes)')
    except socket.timeout:
        pass
    found = []
    for f in records:
        assert f[2] == b'\x06', f[2]
        source = (socket.inet_ntoa(f[3]), int.from_bytes(f[7], 'big'))
        dest = (socket.inet_ntoa(f[4]), int.from_bytes(f[8], 'big'))
        payload = f[15]
        assert payload.startswith((b'OPTIONS ', b'SIP/2.0 200 ')), payload[:50]
        assert b'HTTP/1.1' not in payload and SENTINEL not in payload
        tag = next(tag for tag, _, _, _ in expected if b'Call-ID: ' + tag.encode() + b'@lab.invalid\r\n' in payload)
        found.append((tag, source, dest, payload.startswith(b'OPTIONS ')))
    assert sorted(found) == sorted(expected), (found, expected)


def main():
    # certgen writes only inside this disposable container.
    for directory in ('/fixtures', '/server', '/client'):
        Path(directory).mkdir(exist_ok=True)
    Path('/fixtures/server.toml').write_text('')
    subprocess.run(['sh', 'lab/stream/certgen.sh'], check=True)
    with tempfile.TemporaryDirectory(prefix='ksip-observe-transport-') as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as collector:
        root = Path(tmp)
        shutil.copyfile('artifacts/rust-production.wasm', root / 'router.wasm')
        for name in ('ca.pem', 'server.pem', 'server.key'):
            shutil.copyfile('/server/' + name, root / name)
        (root / 'users.ha1').write_text('alice:sip.lab.invalid:' + sha('alice:sip.lab.invalid:synthetic') + '\n')
        ports = set()
        while len(ports) < 5:
            ports.add(reserve_port())
        udp, tcp, tls, ws, wss = ports
        collector.bind((HOST, 0))
        (root / 'observe.toml').write_text(f'[hep]\ntransport="udp"\ndestination="{HOST}:{collector.getsockname()[1]}"\ncapture_id=1001\ntimeout_ms=100\n')
        (root / 'server.toml').write_text(f'''[server]
listen='{HOST}:{udp}'
workers=1
queue_capacity=16
[routing]
component='router.wasm'
[application]
domain='sip.lab.invalid'
[registrar]
credentials='users.ha1'
nonce_ttl_seconds=30
advertised='{HOST}:{udp}'
[stream]
tcp_listen='{HOST}:{tcp}'
tls_listen='{HOST}:{tls}'
certificate='server.pem'
private_key='server.key'
client_ca='ca.pem'
[websocket]
ws_listen='{HOST}:{ws}'
wss_listen='{HOST}:{wss}'
certificate='server.pem'
private_key='server.key'
''')
        with tempfile.TemporaryFile() as logs:
            proc = subprocess.Popen([BINARY, '--config', str(root / 'server.toml')], env=dict(os.environ, KSIP_OBSERVABILITY=str(root / 'observe.toml')), stdout=logs, stderr=logs)
            try:
                deadline = time.monotonic() + 20
                while True:
                    if proc.poll() is not None:
                        logs.seek(0)
                        raise RuntimeError('server exited: ' + logs.read().decode(errors='replace')[-3000:])
                    try:
                        with socket.create_connection((HOST, tcp), timeout=.2):
                            break
                    except OSError:
                        assert time.monotonic() < deadline, 'server startup timeout'
                        time.sleep(.05)
                for label, port in [('tcp', tcp), ('tls', tls)]:
                    with contextlib.closing(socket.create_connection((HOST, port), timeout=3)) as raw:
                        if label == 'tls':
                            ctx = ssl.create_default_context(cafile='/client/ca.crt')
                            ctx.load_cert_chain('/client/client.crt', '/client/client.key')
                            sock = ctx.wrap_socket(raw, server_hostname='ksip.lab.invalid')
                        else:
                            sock = raw
                        with contextlib.closing(sock):
                            sock.settimeout(3)
                            peer, local = sock.getsockname(), sock.getpeername()
                            first, second = request(label+'1', label.upper()), request(label+'2', label.upper())
                            sock.sendall(b'\r\n\r\n' + first[:17])
                            collector.settimeout(.2)
                            try:
                                collector.recv(65535)
                                raise AssertionError('HEP emitted for keepalive or incomplete SIP')
                            except socket.timeout:
                                pass
                            sock.sendall(first[17:] + second)
                            pending = response(sock)
                            assert not response(sock, pending)
                            expected = [(tag, source, dest, incoming) for tag in (label+'1', label+'2') for source, dest, incoming in ((peer, local, True), (local, peer, False))]
                            check_records(collector, expected)
                    print('PASS', label, 'fragmented + coalesced, keepalive excluded, 4 HEP records', flush=True)
                for label, port, secure in [('ws', ws, False), ('wss', wss, True)]:
                    # Reuse the existing WS framing fixture, with the stream lab's verified certificate.
                    if secure:
                        original = ssl.create_default_context
                        def verified(*args, **kwargs):
                            ctx = original(cafile='/client/ca.crt')
                            wrap = ctx.wrap_socket
                            ctx.wrap_socket = lambda sock, **kw: wrap(sock, server_hostname='ksip.lab.invalid')
                            return ctx
                        ssl.create_default_context = verified
                    try:
                        client = WebSocket(port, secure, '/server/server.pem')
                    finally:
                        if secure:
                            ssl.create_default_context = original
                    try:
                        peer, local = client.sock.getsockname(), client.sock.getpeername()
                        client.send('\r\n')
                        client.send(request(label, label.upper()).decode())
                        result = client.recv()
                        if result == '\r\n':
                            result = client.recv()
                        assert result.startswith('SIP/2.0 200 '), result[:100]
                        check_records(collector, [(label, peer, local, True), (label, local, peer, False)])
                    finally:
                        client.close()
                    print('PASS', label, 'post-decryption SIP, keepalive excluded, 2 HEP records', flush=True)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
                logs.seek(0)
                assert SENTINEL not in logs.read(), 'secret in server log'


if __name__ == '__main__':
    main()
