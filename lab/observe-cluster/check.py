"""Real loopback cluster observation gate; no captures or credentials written out."""
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import socket
import struct
import subprocess
import tempfile
import sys
import threading
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, '/src/lab/cluster-sip')
import live
from wire import Endpoint, INGRESS, OWNER, invite


class ReplayEndpoint(Endpoint):
    """Keep the authenticated request in memory only until its first replay."""
    def send(self, server, method, uri, to, call, seq, extra=(), branch=None):
        via = super().send(server, method, uri, to, call, seq, extra, branch)
        if method == "REGISTER" and any(h.startswith("Authorization:") for h in extra):
            self.replay = (server, method, uri, to, call, seq, extra, via)
        return via

    def retransmit(self):
        server, _, _, _, call, seq, _, _ = self.replay
        super().send(*self.replay)
        del self.replay
        assert self.receive(server, call, f"{seq} REGISTER").startswith("SIP/2.0 200 ")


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
                self.wfile.write(b'{}')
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
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='ksip-observe-cluster-')))
        capture = Capture(stack)
        traces = Traces(stack)
        key = root / 'correlation.key'
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        original = live.prepare_node
        def observed(stack, root, bind, users, **kwargs):
            config = root / ('observe-%s.toml' % bind[1])
            config.write_text('correlation_key_file="%s"\n[hep]\ntransport="udp"\ndestination="127.0.0.1:%d"\ncapture_id=%d\nudp_max_datagram_bytes=1792\n' % (key, capture.sock.getsockname()[1], 1001 if bind == INGRESS else 1002))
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
        alice, bob = ReplayEndpoint(stack, 'alice'), Endpoint(stack, 'bob')
        pair = live.paired(stack, root, alice, bob)
        live.published(pair, bob, True)
        alice.retransmit()
        time.sleep(.2)
        invite(alice, bob, egress=OWNER)
        time.sleep(.5)
        assert capture.error is None, capture.error
        frames = capture.frames[:]
        for client in (alice, bob):
            registration = [f[3] for f in frames if 'Call-ID: '+client.registration+'\r\n' in f[3]]
            assert any(p.startswith('SIP/2.0 401 ') for p in registration)
            assert any(p.startswith('SIP/2.0 200 ') for p in registration)
            assert sum(p.startswith('REGISTER ') for p in registration) >= 2
            if client is alice:
                assert sum(p.startswith('REGISTER ') and f'CSeq: {alice.seq} REGISTER' in p
                           for p in registration) == 2
            assert all('nonce=' not in p and 'WWW-Authenticate:' not in p and
                       'Authorization:' not in p for p in registration)
        print('PASS two Digest REGISTER challenge and success exchanges without authentication material')
        invites = [f for f in frames if f[3].startswith('INVITE ')]
        calls = Counter(next(line[9:] for line in f[3].split('\r\n') if line.startswith('Call-ID: ')) for f in invites)
        common = [call for call in calls if {f[0] for f in invites if 'Call-ID: '+call+'\r\n' in f[3]} == {1001, 1002}]
        assert len(common) == 1, (len(invites), calls)
        call = common[0]
        matches = [f for f in invites if 'Call-ID: '+call+'\r\n' in f[3]]
        assert any(f[0] == 1001 and f[1] == alice.sock.getsockname() and f[2] == INGRESS for f in matches)
        assert any(f[0] == 1002 and f[1] == OWNER and f[2] == bob.sock.getsockname() for f in matches)
        assert all((f[0] == 1001 and INGRESS in f[1:3]) or (f[0] == 1002 and OWNER in f[1:3]) for f in frames)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            spans = traces.spans()
            if any(span['name'] == 'ksip.cluster.submit' for _, span in spans):
                break
            time.sleep(.05)
        nodes = {node for node, _ in spans}
        assert nodes == {'node-1', 'node-2'}, nodes
        replays = [(node, span) for node, span in spans if span['name'] == 'ksip.registrar.retransmission']
        assert len(replays) == 1 and replays[0][0] == 'node-1'
        def attrs(span):
            return {a['key']: a['value']['stringValue'] for a in span['attributes']}
        invite_spans = [(node, span) for node, span in spans if attrs(span).get('sip.method') == 'INVITE']
        first = {span['traceId'] for node, span in invite_spans if node == 'node-1'}
        second = {span['traceId'] for node, span in invite_spans if node == 'node-2'}
        shared = first & second
        assert len(shared) == 1, (len(first), len(second), len(shared))
        selected = [(node, span) for node, span in spans if span['traceId'] in shared]
        ids1 = {span['spanId'] for node, span in selected if node == 'node-1'}
        ids2 = {span['spanId'] for node, span in selected if node == 'node-2'}
        assert ids1 and ids2 and ids1.isdisjoint(ids2), 'span IDs collide between nodes'
        cluster = [attrs(span) for node, span in selected if node == 'node-1' and span['name'] == 'ksip.cluster.submit']
        assert any(a.get('ksip.owner_node') == '1' and a.get('ksip.owner_epoch') == '11' and int(a.get('ksip.flow_id', '0')) > 0 for a in cluster), cluster
        print('PASS shared call trace, distinct cross-node span IDs and owner/epoch/flow metadata')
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


def independent_domains():
    # These are separate server trust domains, not tenants within a deployment.
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='ksip-observe-scope-')))
        receivers = [Traces(stack), Traces(stack)]
        nodes = []
        for i in range(2):
            directory = root / str(i)
            directory.mkdir(mode=0o700)
            key = directory / 'key'
            key.write_bytes(os.urandom(32))
            key.chmod(0o600)
            config = directory / 'observe.toml'
            config.write_text('correlation_key_file="%s"\noperator_dir="%s"\n[otel]\ndestination="127.0.0.1:%d"\nnode_id="scope-%d"\n' % (key, directory, receivers[i].server.server_port, i))
            process = subprocess.Popen([os.environ['KSIP_BIN'], '--listen', '127.0.0.1:%d' % (15160+i)],
                                       env=dict(os.environ, KSIP_OBSERVABILITY=str(config)),
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(live.stop, process)
            nodes.append((directory, process))
        start_ms = int(time.time() * 1000) - 1000
        call = 'identical-call@scope.invalid'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.1', 0))
            client.settimeout(.3)
            for i, (_, process) in enumerate(nodes):
                for tag in ('one', 'two'):
                    request = ('OPTIONS sip:health@localhost SIP/2.0\r\n'
                               'Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d\r\n'
                               'From: <sip:a@localhost>;tag=%s\r\n'
                               'To: <sip:health@localhost>\r\nCall-ID: %s\r\n'
                               'CSeq: 1 OPTIONS\r\nMax-Forwards: 10\r\nContent-Length: 0\r\n\r\n'
                               % (client.getsockname()[1], tag, i, tag, call)).encode()
                    deadline = time.monotonic() + 10
                    while True:
                        assert process.poll() is None and time.monotonic() < deadline
                        client.sendto(request, ('127.0.0.1', 15160+i))
                        try:
                            reply, source = client.recvfrom(4096)
                            assert source == ('127.0.0.1', 15160+i) and reply.startswith(b'SIP/2.0 200 ')
                            break
                        except socket.timeout:
                            continue
        def lookup(i, node):
            request = dict(call_id=call, from_ms=start_ms, to_ms=int(time.time()*1000)+1000, node_id=node)
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(2)
                sock.connect(str(nodes[i][0] / 'observe.sock'))
                sock.sendall(json.dumps(request).encode())
                return json.loads(sock.recv(4096))
        results = []
        for i in range(2):
            deadline = time.monotonic() + 4
            while True:
                found = lookup(i, 'scope-%d' % i)
                if found and len(found) == 2:
                    break
                assert time.monotonic() < deadline, 'two in-domain traces not indexed'
                time.sleep(.05)
            assert lookup(i, 'scope-%d' % (1-i)) is None
            results.append(set(found))
            spans = receivers[i].spans()
            exported = {span['traceId'] for _, span in spans}
            assert set(found) <= exported
        assert results[0].isdisjoint(results[1]), 'separate key domains share trace identifiers'
        print('PASS separate trust domains: identical Call-ID, two distinct From-tag traces each, disjoint IDs and cross-node lookup denial')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    run()
    independent_domains()
