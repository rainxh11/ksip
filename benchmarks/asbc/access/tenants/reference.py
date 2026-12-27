"""Run the shared two-tenant wire scenario against isolated Kamailio."""
import hashlib
import os
from pathlib import Path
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
        ha1 = digest(f'{user}:pbx.invalid:{probe.PASSWORDS[user]}')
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
                raise AssertionError('invalid tenant configuration')
            with (root / 'server.log').open('w+b') as log:
                server = subprocess.Popen(['kamailio', '-DD', '-E', '-m', '32', '-M', '8', '-f', str(cfg)], stdout=log, stderr=log, start_new_session=True)
                deadline = time.monotonic() + 5
                while True:
                    if server.poll() is not None:
                        raise AssertionError('reference exited during startup')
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
                # Either retry can arrive before the other initial REGISTER.
                pending, confirmed = {}, set()
                for _ in range(2 * len(entries)):
                    raw, peer = sip.recv_register(pbx)
                    message = raw.decode()
                    assert not sip.fields(message, 'X-authorization-jwt')
                    contact, = sip.fields(message, 'Contact')
                    user, = [name for name in probe.PASSWORDS if f'sip:{name}@' in contact]
                    auth = sip.fields(message, 'Authorization')
                    if not auth:
                        assert user not in pending
                        pending[user] = message
                        challenge = 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n'
                        pbx.sendto(sip.pbx_reply(message, 401, challenge), peer)
                    else:
                        assert len(auth) == 1 and user in pending and user not in confirmed
                        probe.verify_retry(pending[user], message, user, "synthetic-nonce")
                        confirmed.add(user)
                        extra = 'Expires: 60\r\nContact: ' + contact.replace('expires=60', 'expires=59') + '\r\n'
                        pbx.sendto(sip.pbx_reply(message, 200, extra), peer)
                assert confirmed == set(probe.PASSWORDS)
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
