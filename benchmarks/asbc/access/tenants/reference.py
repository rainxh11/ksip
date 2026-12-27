"""Run the shared two-tenant wire scenario against isolated Kamailio."""
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs

import access_server_wire as sip
import parking_wire as parking
import probe


class Http(probe.Introspection):
    def do_POST(self):
        if self.path != '/digest':
            return super().do_POST()
        size = int(self.headers.get('Content-Length', '0'))
        assert 0 < size <= 256
        body = parse_qs(self.rfile.read(size).decode(), strict_parsing=True)
        user = body.get('user', [''])[0]
        assert set(body) == {'user'} and user in ('m-alice.blue', 'm-bob.green')
        digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
        cnonce = secrets.token_hex(16)
        ha1 = digest(f'{user}:pbx.invalid:{sip.PASSWORD}')
        ha2 = digest('REGISTER:sip:local.sip')
        response = digest(f'{ha1}:synthetic-nonce:00000001:{cnonce}:auth:{ha2}')
        data = (f'Digest username="{user}", realm="pbx.invalid", nonce="synthetic-nonce", '
                f'uri="sip:local.sip", response="{response}", algorithm=SHA-256, '
                f'qop=auth, nc=00000001, cnonce="{cnonce}"').encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)


def main():
    if not Path('/.dockerenv').is_file() or set(os.listdir('/sys/class/net')) != {'lo'}:
        raise SystemExit('requires Linux Docker --network none')
    with tempfile.TemporaryDirectory(prefix='ksip-tenants-reference-') as temp:
        root = Path(temp)
        http = ThreadingHTTPServer((sip.HOST, 0), Http)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pbx.bind((sip.HOST, sip.PBX_PORT))
        pbx.settimeout(5)
        clients = []
        server = None
        try:
            config = Path(__file__).with_name('reference.cfg').read_text().replace('@HTTP_PORT@', str(http.server_port)).replace('@BASIC@', sip.BASIC)
            cfg = root / 'reference.cfg'
            cfg.write_text(config)
            check = subprocess.run(['kamailio', '-c', '-f', str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
            if check.returncode:
                raise AssertionError('invalid configuration: ' + check.stdout.decode(errors='replace'))
            with (root / 'server.log').open('w+b') as log:
                server = subprocess.Popen(['kamailio', '-DD', '-E', '-m', '32', '-M', '8', '-f', str(cfg)], stdout=log, stderr=log, start_new_session=True)
                deadline = time.monotonic() + 5
                while True:
                    if server.poll() is not None:
                        log.seek(0)
                        raise AssertionError('server exited: ' + log.read().decode(errors='replace')[-4000:])
                    try:
                        clients.append(sip.Ws(5080))
                        break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < deadline, 'server startup timeout'
                        time.sleep(.05)
                clients.append(sip.Ws(5080))
                entries = list(probe.TOKENS.items())
                for i, client in enumerate(clients):
                    client.send(probe.registration(probe.IDENTITIES[1-i][0], entries[i][0], seq=10))
                    assert client.recv().startswith('SIP/2.0 403 ')
                    sip.no_pbx(pbx)
                print('PASS cross-identity registration denied', flush=True)
                for client, (token, (user, _, _)) in zip(clients, entries):
                    client.send(probe.registration(user, token))
                first_users = set()
                for _ in entries:
                    raw, peer = sip.recv_register(pbx)
                    first = raw.decode()
                    assert not sip.fields(first, 'Authorization') and not sip.fields(first, 'X-authorization-jwt')
                    contact = sip.fields(first, 'Contact')
                    assert len(contact) == 1
                    matches = [f'{user}.{tenant}' for user, _, tenant in probe.IDENTITIES if f'sip:{user}.{tenant}@' in contact[0]]
                    assert len(matches) == 1 and matches[0] not in first_users
                    first_users.add(matches[0])
                    pbx.sendto(sip.pbx_reply(first, 401, 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n'), peer)
                retry_users = set()
                for _ in entries:
                    raw, peer = sip.recv_register(pbx)
                    retry = raw.decode()
                    auth = sip.fields(retry, 'Authorization')
                    assert len(auth) == 1 and not sip.fields(retry, 'X-authorization-jwt')
                    contact = sip.fields(retry, 'Contact')
                    assert len(contact) == 1
                    matches = [user for user in first_users if f'sip:{user}@' in contact[0]]
                    assert len(matches) == 1 and matches[0] not in retry_users
                    user = matches[0]
                    retry_users.add(user)
                    match = re.fullmatch(r'Digest username="([^"]+)", realm="pbx.invalid", nonce="synthetic-nonce", uri="sip:local.sip", response="([0-9a-f]{64})", algorithm=SHA-256, qop=auth, nc=00000001, cnonce="([0-9a-f]{32})"', auth[0])
                    assert match and match[1] == user
                    digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
                    ha1 = digest(f'{user}:pbx.invalid:{sip.PASSWORD}')
                    ha2 = digest('REGISTER:sip:local.sip')
                    expected = digest(f'{ha1}:synthetic-nonce:00000001:{match[3]}:auth:{ha2}')
                    assert hmac.compare_digest(match[2], expected)
                    pbx.sendto(sip.pbx_reply(retry, 200, 'Expires: 60\r\nContact: ' + contact[0].replace('expires=60', 'expires=59') + '\r\n'), peer)
                for client in clients:
                    assert client.recv().startswith('SIP/2.0 200 ')
                print('PASS simultaneous tenant registrations', flush=True)
                for i, (user, _, tenant) in enumerate(probe.IDENTITIES):
                    probe.invite(pbx, 5060, f'{user}.{tenant}', clients[i], clients[1-i])
                for target in ('m-alice.green', 'm-bob.blue'):
                    call_id = secrets.token_hex(8) + '@tenant.invalid'
                    message = parking.pbx_invite(5060, call_id, 'z9hG4bK' + secrets.token_hex(8)).replace('m-alice.blue', target)
                    pbx.sendto(message.encode(), (sip.HOST, 5060))
                    parking.recv_pbx(pbx, lambda x: x.startswith('SIP/2.0 ') and int(x[8:11]) >= 300 and sip.fields(x, 'Call-ID') == [call_id])
                    for client in clients:
                        probe.quiet(client)
                print('PASS cross-tenant inbound identities denied', flush=True)
        finally:
            for client in clients:
                client.close()
            if server:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
            pbx.close()
            http.shutdown()
            http.server_close()
            thread.join(timeout=5)


if __name__ == '__main__':
    main()
