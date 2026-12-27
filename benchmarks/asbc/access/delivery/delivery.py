"""Opt-in loopback delivery journal for the existing parking wire suites."""
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import time
from urllib.parse import parse_qs
from urllib.parse import urlencode

if not Path('/.dockerenv').is_file() or set(os.listdir('/sys/class/net')) != {'lo'}:
    raise SystemExit('requires Linux Docker --network none')

class Sink:
    def __init__(self, path):
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE events (kind TEXT NOT NULL, call_id TEXT NOT NULL, token TEXT NOT NULL, PRIMARY KEY(kind, call_id))')

    def record(self, kind, call_id, token=''):
        assert kind in ('invite', 'cancel') and isinstance(call_id, str) and 0 < len(call_id) <= 256
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute('INSERT OR IGNORE INTO events VALUES (?, ?, ?)', (kind, call_id, token))
            stored = db.execute('SELECT token FROM events WHERE kind=? AND call_id=?', (kind, call_id)).fetchone()[0]
        return stored

    def count(self, kind, call_id):
        with sqlite3.connect(self.path, timeout=5) as db:
            return db.execute('SELECT count(*) FROM events WHERE kind=? AND call_id=?', (kind, call_id)).fetchone()[0]

with tempfile.TemporaryDirectory(prefix='ksip-delivery-') as folder:
    sink = Sink(str(Path(folder) / 'events.sqlite'))
    target = sys.argv[1]
    if target == 'kamailio':
        import kamailio.wire as w
        original = w.MockHttp.do_POST
        def post(self):
            if self.path != '/wake':
                return original(self)
            length = int(self.headers.get('Content-Length', '0'))
            assert 0 < length <= 1024
            body = parse_qs(self.rfile.read(length).decode(), strict_parsing=True)
            assert set(body) == {'device', 'call_id'} and body['device'] == ['alice-blue-browser'] and len(body['call_id']) == 1
            call = body['call_id'][0]
            token = sink.record('invite', call, secrets.token_hex(16))
            self.server.tokens[call] = token
            self.server.wakes.append((body['device'][0], call))
            self.send_response(200)
            self.send_header('Content-Length', str(len(token)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(token.encode())
        w.MockHttp.do_POST = post
        with w.Router(parking=True) as router, w.udp() as pbx:
            registration, peer = router.register(pbx)
            router.confirm(pbx, registration, peer)
            router.ws.close()
            time.sleep(.3)
            invite = w.inbound_request()
            call = w.sip.fields(invite, 'Call-ID')[0]
            pbx.sendto(invite.encode(), w.PROXY)
            ringing, _ = w.recv_udp(pbx)
            while not ringing.startswith('SIP/2.0 180 '):
                ringing, _ = w.recv_udp(pbx)
            pbx.sendto(invite.encode(), w.PROXY)
            duplicate, _ = w.recv_udp(pbx)
            assert duplicate == ringing
            deadline = time.monotonic() + 3
            while call not in router.http.tokens and time.monotonic() < deadline:
                time.sleep(.01)
            token = router.http.tokens[call]
            assert sink.count('invite', call) == 1 and router.http.wakes == [('alice-blue-browser', call)]
            connection = http.client.HTTPConnection(w.HOST, router.http.server_port, timeout=3)
            connection.request('POST', '/wake', urlencode({'device': 'alice-blue-browser', 'call_id': call}), {'Content-Type': 'application/x-www-form-urlencoded'})
            replay = connection.getresponse()
            assert replay.status == 200 and replay.read().decode() == token
            connection.close()
            assert sink.count('invite', call) == 1 and len(router.http.wakes) == 2
            replacement = router.client()
            registration, peer = router.register(pbx, ws=replacement, seq=2, wake=token)
            router.confirm(pbx, registration, peer, ws=replacement)
            replacement.sock.settimeout(8)
            branch = w.recv_ws(replacement, 'INVITE ')
            assert w.sip.fields(branch, 'Call-ID') == [call]
            reply = w.response(branch)
            replacement.send(reply)
            accepted, _ = w.recv_udp(pbx)
            while not accepted.startswith('SIP/2.0 200 '):
                accepted, _ = w.recv_udp(pbx)
            common = dict(call_id=call, from_value=w.sip.fields(invite, 'From')[0], to_value=w.sip.fields(reply, 'To')[0], routes=list(reversed(w.sip.fields(accepted, 'Record-Route'))))
            pbx.sendto(w.inbound_request('ACK', **common).encode(), w.PROXY)
            assert w.sip.fields(w.recv_ws(replacement, 'ACK '), 'Call-ID') == [call]
            pbx.sendto(w.inbound_request('BYE', seq=2, **common).encode(), w.PROXY)
            bye = w.recv_ws(replacement, 'BYE ')
            replacement.send(w.sip.pbx_reply(bye, 200).decode())
            final, _ = w.recv_udp(pbx)
            assert final.startswith('SIP/2.0 200 ') and w.sip.fields(final, 'CSeq') == ['2 BYE']
            assert sink.count('invite', call) == 1
        print('PASS kamailio: durable wake, retransmission, sink replay, reconnect, INVITE/200/ACK/BYE/200', flush=True)
    else:
        import parking_wire as p
        def handle(self):
            try:
                size = int(self.headers.get('Content-Length', '0'))
                assert 0 < size <= 4096
                raw = self.rfile.read(size)
                timestamp = self.headers[p.PUSH_PREFIX + 'Timestamp']
                nonce = self.headers[p.PUSH_PREFIX + 'Nonce']
                signature = self.headers[p.PUSH_PREFIX + 'Signature']
                signed = f'{timestamp}\n{nonce}\n{self.command}\n{self.path}\n'.encode() + raw
                assert hmac.compare_digest(hmac.new(p.PUSH_SECRET.encode(), signed, hashlib.sha256).hexdigest(), signature)
                payload = json.loads(raw)
                if self.path == '/internal/v1/call-events':
                    kind, call = payload['event_type'], payload['call_id']
                    sink.record(kind, call)
                    assert sink.count(kind, call) == 1
                    result, status = b'{"accepted":true,"target_count":1}', 202
                else:
                    assert self.path in ('/internal/v1/push-bindings', '/internal/v1/push-bindings/refresh', '/internal/v1/push-bindings/remove')
                    result, status = b'', 204
                with p.Gateway.lock:
                    if self.headers.get('X-Lab-Replay') != '1':
                        p.Gateway.requests.append((self.command, self.path, payload))
                    p.Gateway.sink_port = self.server.server_port
                self.send_response(status)
                self.send_header('Content-Length', str(len(result)))
                self.send_header('Connection', 'close')
                self.end_headers()
                if result:
                    self.wfile.write(result)
            except BaseException as exc:
                with p.Gateway.lock:
                    p.Gateway.error = exc
                raise
        p.Gateway.do_POST = p.Gateway.do_PUT = handle
        old_wait = p.wait_event
        def wait(kind, call_id, count=1, timeout=5):
            found = old_wait(kind, call_id, count, timeout)
            assert sink.count(kind, call_id) == 1
            raw = json.dumps(found[0], separators=(',', ':')).encode()
            timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
            path = '/internal/v1/call-events'
            signed = f'{timestamp}\n{nonce}\nPOST\n{path}\n'.encode() + raw
            signature = hmac.new(p.PUSH_SECRET.encode(), signed, hashlib.sha256).hexdigest()
            headers = {p.PUSH_PREFIX + 'Timestamp': timestamp, p.PUSH_PREFIX + 'Nonce': nonce,
                       p.PUSH_PREFIX + 'Signature': signature, 'X-Lab-Replay': '1'}
            connection = http.client.HTTPConnection(p.HOST, p.Gateway.sink_port, timeout=3)
            connection.request('POST', path, raw, headers)
            replay = connection.getresponse()
            assert replay.status == 202
            replay.read()
            connection.close()
            assert sink.count(kind, call_id) == 1
            return found
        p.wait_event = wait
        sys.argv = ['parking_wire.py', '/usr/local/bin/ksip', '/policy.wasm']
        p.main()
        print('PASS ' + target + ': durable event journal and sink replay checks', flush=True)
