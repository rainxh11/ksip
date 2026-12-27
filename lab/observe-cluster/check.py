"""Real loopback cluster observation gate; no captures or credentials written out."""
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import socket
import struct
import sys
import threading
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, '/src/lab/cluster-sip')
import live
from wire import Endpoint, INGRESS, OWNER, invite


def decode(data):
    assert data[:4] == b'HEP3' and int.from_bytes(data[4:6], 'big') == len(data)
    pos, fields = 6, {}
    while pos < len(data):
        vendor, kind, size = struct.unpack_from('!HHH', data, pos)
        assert vendor == 0 and kind not in fields and 6 < size <= len(data) - pos
        fields[kind] = data[pos + 6:pos + size]
        pos += size
    assert pos == len(data) and set(fields) == {1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 15}
    assert fields[1] == b'\x02' and fields[2] == b'\x11' and fields[11] == b'\x01'
    assert abs(time.time() - int.from_bytes(fields[9], 'big')) < 60
    assert int.from_bytes(fields[10], 'big') < 1000000
    src, dst = [(str(ipaddress.ip_address(fields[k])), int.from_bytes(fields[k+4], 'big')) for k in (3, 4)]
    assert src[0] == dst[0] == '127.0.0.1'
    payload = fields[15].decode('ascii')
    assert 'sip:hidden@redacted.invalid' in payload or payload.startswith('SIP/2.0 ')
    assert 'Authorization:' not in payload and 'Content-Length: 0\r\n\r\n' in payload
    return int.from_bytes(fields[12], 'big'), src, dst, payload


class Capture:
    def __init__(self, stack):
        self.sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(.1)
        self.frames, self.error, self.running = [], None, True
        self.thread = threading.Thread(target=self.collect, daemon=True)
        self.thread.start()
        stack.callback(self.close)

    def collect(self):
        while self.running:
            try:
                data, _ = self.sock.recvfrom(65535)
                self.frames.append(decode(data))
            except socket.timeout:
                continue
            except Exception as exc:
                self.error = exc
                return

    def close(self):
        self.running = False
        self.thread.join(2)
        assert not self.thread.is_alive()
        if self.error:
            raise self.error


class Traces:
    def __init__(self, stack):
        self.items = []
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                assert self.path == '/v1/traces'
                body = self.rfile.read(int(self.headers['Content-Length']))
                owner.items.append(json.loads(body))
                self.send_response(200)
                self.end_headers()
            def log_message(self, *_):
                pass
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        stack.callback(self.close)

    def close(self):
        self.server.shutdown()
        self.thread.join(2)
        self.server.server_close()

    def spans(self):
        result = []
        for item in self.items:
            for resource in item['resourceSpans']:
                attrs = {a['key']: a['value']['stringValue'] for a in resource['resource']['attributes']}
                for scope in resource['scopeSpans']:
                    for span in scope['spans']:
                        result.append((attrs['service.instance.id'], span))
        return result


def run():
    os.umask(0o077)
    with ExitStack() as stack:
        import tempfile
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='ksip-observe-cluster-')))
        capture = Capture(stack)
        traces = Traces(stack)
        original = live.prepare_node
        def observed(stack, root, bind, users, **kwargs):
            config = root / ('observe-%s.toml' % bind[1])
            config.write_text('[hep]\ntransport="udp"\ndestination="127.0.0.1:%d"\ncapture_id=%d\nudp_max_datagram_bytes=1792\n' % (capture.sock.getsockname()[1], 1001 if bind == INGRESS else 1002))
            with config.open('a') as settings:
                settings.write('[otel]\ndestination="127.0.0.1:%d"\nnode_id="node-%d"\n' % (traces.server.server_port, 1 if bind == INGRESS else 2))
            old = os.environ.get('KSIP_OBSERVABILITY')
            os.environ['KSIP_OBSERVABILITY'] = str(config)
            try:
                return original(stack, root, bind, users, **kwargs)
            finally:
                if old is None:
                    del os.environ['KSIP_OBSERVABILITY']
                else:
                    os.environ['KSIP_OBSERVABILITY'] = old
        live.prepare_node = observed
        alice, bob = Endpoint(stack, 'alice'), Endpoint(stack, 'bob')
        pair = live.paired(stack, root, alice, bob)
        live.published(pair, bob, True)
        time.sleep(.2)
        invite(alice, bob, egress=OWNER)
        time.sleep(.5)
        assert capture.error is None, capture.error
        frames = capture.frames[:]
        invites = [f for f in frames if f[3].startswith('INVITE ')]
        calls = Counter(next(line[9:] for line in f[3].split('\r\n') if line.startswith('Call-ID: ')) for f in invites)
        common = [call for call in calls if {f[0] for f in invites if 'Call-ID: '+call+'\r\n' in f[3]} == {1001, 1002}]
        assert len(common) == 1, (len(invites), calls)
        call = common[0]
        matches = [f for f in invites if 'Call-ID: '+call+'\r\n' in f[3]]
        assert any(f[0] == 1001 and f[1] == alice.sock.getsockname() and f[2] == INGRESS for f in matches)
        assert any(f[0] == 1002 and f[1] == OWNER and f[2] == bob.sock.getsockname() for f in matches)
        assert all((f[0] == 1001 and INGRESS in f[1:3]) or (f[0] == 1002 and OWNER in f[1:3]) for f in frames)
        spans = traces.spans()
        nodes = {node for node, _ in spans}
        assert nodes == {'node-1', 'node-2'}, nodes
        print('PASS authenticated registration, owner-routed INVITE/ACK/BYE and independent HEP endpoint decoding; frames=%d node_counts=%s trace_nodes=%s spans=%d' % (len(frames), dict(Counter(f[0] for f in frames)), sorted(nodes), len(spans)))
        live.stop(pair[0])
        time.sleep(3.3)
        invite(alice, bob, egress=OWNER, denied=(404, 480, 503))
        live.stop(pair[1])
        restart = root / 'restart'
        restart.mkdir(mode=0o700)
        fresh = live.paired(stack, restart, alice, bob, epoch=12, previous=pair[2].parent)
        invite(alice, bob, egress=OWNER, denied=(404,))
        live.published(fresh, bob, False)
        bob.register(OWNER)
        live.published(fresh, bob, True)
        time.sleep(.2)
        invite(alice, bob, egress=OWNER)
        print('PASS owner loss and old epoch deny stale flow; fresh registration restores routing')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    run()
