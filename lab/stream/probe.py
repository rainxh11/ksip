"""Synthetic bounded SIP stream and mutual-TLS integration assertions."""
import json
import re
import socket
import ssl
import subprocess
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
HOST = 'ksip.lab.invalid'
TCP = (HOST, 5060)
TLS = (HOST, 5061)
CERTS = Path('/certs')
results = []


def packet(callid, transport='TCP', method='OPTIONS', body=b'', content_length=None):
    length = len(body) if content_length is None else content_length
    return (f'{method} sip:health@localhost SIP/2.0\r\n'
            f'Via: SIP/2.0/{transport} 172.29.86.20:5070;branch=z9hG4bK-{uuid.uuid4().hex}\r\n'
            'From: <sip:alice@localhost>;tag=synthetic\r\nTo: <sip:health@localhost>\r\n'
            f'Call-ID: {callid}\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\n'
            f'Content-Length: {length}\r\n\r\n').encode() + body


def connect(tls=False, ca='ca.crt', hostname=HOST, client='client'):
    raw = socket.create_connection(TLS if tls else TCP, timeout=4)
    raw.settimeout(3)
    if not tls:
        return raw
    context = ssl.create_default_context(cafile=str(CERTS / ca))
    if client:
        context.load_cert_chain(str(CERTS / f'{client}.crt'), str(CERTS / f'{client}.key'))
    try:
        return context.wrap_socket(raw, server_hostname=hostname)
    except Exception:
        raw.close()
        raise


class Reader:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = b''

    def receive(self):
        while b'\r\n\r\n' not in self.buffer:
            part = self.sock.recv(65536)
            assert part, 'stream closed before complete response headers'
            self.buffer += part
            assert len(self.buffer) <= 65536, 'oversized response'
        header, body = self.buffer.split(b'\r\n\r\n', 1)
        found = re.findall(rb'(?im)^(?:content-length|l)\s*:\s*(\d+)\s*$', header)
        assert len(found) == 1, 'missing or ambiguous response Content-Length'
        length = int(found[0])
        assert length <= 49152
        while len(body) < length:
            part = self.sock.recv(65536)
            assert part, 'stream closed before complete response body'
            body += part
        self.buffer = body[length:]
        return header + b'\r\n\r\n' + body[:length]


def assert_response(data, callid):
    assert data.startswith(b'SIP/2.0 200 '), data[:400]
    assert f'Call-ID: {callid}\r\n'.encode() in data, data[:600]


def identifier(prefix):
    return f'{prefix}-{uuid.uuid4().hex}@lab.invalid'


def ready():
    end = time.monotonic() + 30
    while time.monotonic() < end:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(.5)
                sock.sendto(packet(identifier('health'), transport='UDP'), ('172.29.86.10', 5060))
                if sock.recvfrom(65536)[0].startswith(b'SIP/2.0 200 '):
                    return
        except OSError:
            pass
        time.sleep(.2)
    raise AssertionError('UDP listener did not become ready within 30s')


def sipp(name, transport):
    command = ['sipp-new' if transport == 'l1' else 'sipp', f'{HOST}:{5061 if transport == "l1" else 5060}', '-t', transport,
               '-i', '172.29.86.20', '-p', '5071' if transport == 'l1' else '5070',
               '-sf', '/fixtures/options.xml', '-m', '1', '-r', '1', '-timeout', '10s',
               '-timeout_error', '-nostdin', '-trace_msg', '-message_file', str(OUT / f'{name}-messages.log')]
    if transport == 'l1':
        command += ['-tls_cert', '/certs/client.crt', '-tls_key', '/certs/client.key', '-tls_ca', '/certs/ca.crt']
    proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=18)
    (OUT / f'{name}.log').write_text(proc.stdout, encoding='utf-8')
    assert proc.returncode == 0, f'SIPp {name} exit {proc.returncode}'
    assert re.search(r'Successful call\s*\|\s*\d+\s*\|\s*1\b', proc.stdout), 'expected one completed SIPp call'


def framed(tls):
    transport = 'TLS' if tls else 'TCP'
    with connect(tls) as sock:
        reader = Reader(sock)
        first = identifier('fragment')
        data = packet(first, transport, body=b'PING')
        sock.sendall(data[:17])
        time.sleep(.05)
        sock.sendall(data[17:-1])
        sock.settimeout(.2)
        try:
            early = sock.recv(4096)
        except TimeoutError:
            early = None
        assert early is None, f'response before complete body: {early!r}'
        sock.settimeout(3)
        sock.sendall(data[-1:])
        assert_response(reader.receive(), first)
        ids = [identifier('coalesce'), identifier('coalesce')]
        sock.sendall(b''.join(packet(item, transport) for item in ids))
        replies = [reader.receive(), reader.receive()]
        for expected, response in zip(ids, replies):
            assert_response(response, expected)
        assert reader.buffer == b'', 'unexpected additional response'
        ack_id = identifier('ack')
        sock.sendall(packet(ack_id, transport, method='ACK'))
        sock.settimeout(.2)
        try:
            unexpected = sock.recv(4096)
        except TimeoutError:
            unexpected = None
        assert unexpected is None, f'ACK received a response or connection closed: {unexpected!r}'
        sock.settimeout(3)
        healthy = identifier('after-ack')
        sock.sendall(packet(healthy, transport))
        assert_response(reader.receive(), healthy)


def reject_bad_frames(tls):
    transport = 'TLS' if tls else 'TCP'
    for kind in ('duplicate', 'missing', 'oversized'):
        callid = identifier(kind)
        good = packet(identifier('must-not-run'), transport)
        if kind == 'duplicate':
            bad = packet(callid, transport).replace(b'Content-Length: 0\r\n', b'Content-Length: 0\r\nl: 0\r\n')
        elif kind == 'missing':
            bad = packet(callid, transport).replace(b'Content-Length: 0\r\n', b'')
        else:
            bad = packet(callid, transport, content_length=1_000_000_000)
        with connect(tls) as sock:
            sock.sendall(bad + bad + good)
            received = b''
            closed = False
            end = time.monotonic() + 4
            while time.monotonic() < end:
                sock.settimeout(max(.01, end - time.monotonic()))
                try:
                    part = sock.recv(65536)
                except (ConnectionResetError, ssl.SSLError, BrokenPipeError):
                    closed = True
                    break
                except TimeoutError:
                    break
                if not part:
                    closed = True
                    break
                received += part
            assert closed, f'{kind} bad frames did not close the connection'
            assert b'SIP/2.0 200 ' not in received, f'{kind} stream processed a request after framing error'
    with connect(tls) as sock:
        callid = identifier('recovery')
        sock.sendall(packet(callid, transport))
        assert_response(Reader(sock).receive(), callid)


def certificate_rejections():
    for ca, host in [('rogue-ca.crt', HOST), ('ca.crt', 'wrong.lab.invalid')]:
        try:
            with connect(True, ca=ca, hostname=host):
                raise AssertionError(f'unexpected successful server verification: ca={ca} host={host}')
        except ssl.SSLCertVerificationError:
            pass
    for client in (None, 'rogue-client'):
        try:
            with connect(True, client=client) as sock:
                sock.sendall(packet(identifier('untrusted-client'), 'TLS'))
                data = sock.recv(4096)
                assert not data, f'accepted client without trusted certificate: {client}'
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
            pass
    with connect(True) as sock:
        callid = identifier('verified')
        sock.sendall(packet(callid, 'TLS'))
        assert_response(Reader(sock).receive(), callid)


def partial_deadline(tls):
    # The 5s read deadline is absolute for one frame, even if more bytes arrive.
    with connect(tls) as sock:
        sock.sendall(b'OPTIONS sip:health@')
        time.sleep(1)
        sock.sendall(b'localhost SIP/2.0\r\n')
        sock.settimeout(6.5)
        try:
            data = sock.recv(4096)
            assert not data, f'incomplete request received a response: {data!r}'
        except (ConnectionResetError, ssl.SSLError):
            pass
        except TimeoutError as error:
            raise AssertionError('partial-frame read deadline did not close connection') from error


def check(name, fn):
    start = time.monotonic()
    try:
        fn()
        error = None
        print(f'PASS {name}', flush=True)
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    results.append({'name': name, 'seconds': round(time.monotonic() - start, 3), 'error': error})
    return error is None


if check('udp-ready', ready):
    for name, fn in [
        ('sipp-tcp', lambda: sipp('tcp', 't1')),
        ('sipp-tls', lambda: sipp('tls', 'l1')),
        ('tcp-framing', lambda: framed(False)),
        ('tls-framing', lambda: framed(True)),
        ('tcp-invalid-and-recovery', lambda: reject_bad_frames(False)),
        ('tls-invalid-and-recovery', lambda: reject_bad_frames(True)),
        ('tcp-partial-deadline', lambda: partial_deadline(False)),
        ('tls-partial-deadline', lambda: partial_deadline(True)),
        ('tls-certificate-verification', certificate_rejections),
    ]:
        check(name, fn)
(OUT / 'results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
suite = ET.Element('testsuite', name='ksip-stream', tests=str(len(results)), failures=str(sum(bool(r['error']) for r in results)))
for result in results:
    case = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
    if result['error']:
        ET.SubElement(case, 'failure', message='scenario failed').text = result['error']
ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
raise SystemExit(1 if any(r['error'] for r in results) else 0)
