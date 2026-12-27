"""Two live tenant flows against one isolated KSIP access instance."""
import json
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from urllib.request import parse_http_list, parse_keqv_list

import access_server_wire as sip
import parking_wire as parking

IDENTITIES = (("m-alice", "alice", "blue"), ("m-bob", "bob", "green"))
TOKENS = {sip.synthetic_token(): (user, name, tenant) for user, name, tenant in IDENTITIES}
PASSWORDS = {f'{user}.{tenant}': secrets.token_hex(24) for user, _, tenant in IDENTITIES}


def verify_retry(first, retry, username, nonce):
    assert sip.fields(first, 'Call-ID') == sip.fields(retry, 'Call-ID')
    assert int(sip.fields(retry, 'CSeq')[0].split()[0]) == int(sip.fields(first, 'CSeq')[0].split()[0]) + 1
    scheme, values = sip.fields(retry, 'Authorization')[0].split(' ', 1)
    parts = parse_http_list(values)
    auth = parse_keqv_list(parts)
    assert scheme.lower() == 'digest' and len(parts) == len(auth)
    assert auth['username'] == username and auth['realm'] == 'pbx.invalid'
    assert auth['nonce'] == nonce and auth['algorithm'].upper() == 'SHA-256'
    assert auth['qop'] == 'auth' and auth['nc'] == '00000001' and auth['cnonce']
    assert auth['uri'] == first.split()[1] == retry.split()[1]
    digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
    ha1 = digest(f"{username}:pbx.invalid:{PASSWORDS[username]}")
    ha2 = digest('REGISTER:' + auth['uri'])
    expected = digest(f"{ha1}:{nonce}:00000001:{auth['cnonce']}:auth:{ha2}")
    assert hmac.compare_digest(expected, auth['response']), 'PBX rejected Digest'


class Introspection(BaseHTTPRequestHandler):
    tokens = TOKENS
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        assert self.path == "/introspect" and self.headers.get("Authorization") == "Basic " + sip.BASIC
        size = int(self.headers.get("Content-Length", "0"))
        assert 0 < size <= 4096
        form = parse_qs(self.rfile.read(size).decode())
        identity = self.tokens.get(form.get("token", [""])[0])
        name, tenant = (identity[1], identity[2]) if identity else ("", "")
        data = json.dumps({"active": bool(identity), "sub": name, "name": name,
                           "tenant_code": tenant, "exp": int(time.time()) + 300,
                           "iss": "https://issuer.invalid", "aud": "ksip"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)


def registration(user, token, seq=1):
    return sip.request("REGISTER", seq, token=token).replace("m-alice", user)


def quiet(ws):
    ws.sock.settimeout(0.3)
    try:
        ws.recv()
        raise AssertionError("unexpected WS message")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)


def invite(pbx, port, user, client, other, *, topology=False):
    call_id = secrets.token_hex(8) + "@tenant.invalid"
    message = parking.pbx_invite(port, call_id, "z9hG4bK" + secrets.token_hex(8)).replace("m-alice.blue", user)
    pbx.sendto(message.encode(), (sip.HOST, port))
    finish(pbx, port, user, client, other, call_id, topology=topology)


def finish(pbx, port, user, client, other, call_id, *, topology, resumed_ws=False):
    branch = client.recv()
    assert branch.startswith("INVITE ") and sip.fields(branch, "Call-ID") == [call_id]
    if topology:
        face = "127.0.0.1:5080;transport=ws" if resumed_ws else "127.0.0.1:5060"
        assert sip.fields(branch, "Contact") == [f"<sip:{user.split('.')[0]}@{face}>"]
        assert "127.0.0.1:5090" not in " ".join(sip.fields(branch, "Via") + sip.fields(branch, "v"))
        assert not sip.fields(branch, "m")
    quiet(other)
    route = sip.fields(branch, "Record-Route")
    assert len(route) == 1
    response = sip.pbx_reply(branch, 200, f"Contact: <sip:{user}@browser.invalid;transport=ws>\r\nRecord-Route: {route[0]}\r\n").decode()
    client.send(response)
    accepted, _ = parking.recv_pbx(pbx, parking.status_for(200, "INVITE", call_id))
    pbx.sendto(parking.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), (sip.HOST, port))
    ack = client.recv()
    assert ack.startswith("ACK ") and sip.fields(ack, "Call-ID") == [call_id]
    quiet(other)
    pbx.sendto(parking.pbx_in_dialog("BYE", accepted, 2, pbx).encode(), (sip.HOST, port))
    bye = client.recv()
    assert bye.startswith("BYE ") and sip.fields(bye, "Call-ID") == [call_id]
    client.send(sip.pbx_reply(bye, 200).decode())
    parking.recv_pbx(pbx, lambda x: x.startswith("SIP/2.0 200 ") and sip.fields(x, "CSeq") == ["2 BYE"] and sip.fields(x, "Call-ID") == [call_id])
    quiet(other)
    print("PASS inbound INVITE/200/ACK/BYE/200", user, flush=True)


def main():
    if not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("requires Linux Docker --network none")
    if len(sys.argv) != 3:
        raise SystemExit("usage: probe.py KSIP_BINARY POLICY_COMPONENT")
    with tempfile.TemporaryDirectory(prefix="ksip-tenants-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        (root / "policy.wasm").write_bytes(Path(sys.argv[2]).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [
            {"username": username, "password": password} for username, password in PASSWORDS.items()]}))
        snapshot.chmod(0o600)
        http = ThreadingHTTPServer((sip.HOST, 0), Introspection)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        gateway = ThreadingHTTPServer((sip.HOST, 0), sip.PushGateway)
        gateway_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        gateway_thread.start()
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pbx.bind((sip.HOST, sip.PBX_PORT))
        pbx.settimeout(5)
        udp, ws_port = sip.free_port(socket.SOCK_DGRAM), sip.free_port()
        accounts = "".join(f"\n[[access.accounts]]\nsip_user = '{user}'\nidentity_name = '{name}'\ntenant_code = '{tenant}'\nupstream_username = '{user}.{tenant}'\n" for user, name, tenant in IDENTITIES)
        cfg = root / "server.toml"
        cfg.write_text(f"""[server]
listen = '{sip.HOST}:{udp}'
workers = 1
queue_capacity = 16
[routing]
component = 'policy.wasm'
{"profile = 'csharp-access'" if os.getenv('KSIP_TEST_CSHARP_ACCESS') == '1' else ''}
[application]
domain = 'local.sip'
[websocket]
ws_listen = '{sip.HOST}:{ws_port}'
allowed_origins = []
[access]
dial_users = ['100']
tenant_dial_users = {{ blue = ['100'], green = ['100'] }}
ws_advertised = '{sip.HOST}:{ws_port}'
advertised = '{sip.HOST}:{udp}'
upstream = '{sip.HOST}:{sip.PBX_PORT}'
allowed_sip_domain = 'local.sip'
upstream_realm = 'pbx.invalid'
credential_snapshot = 'credentials.json'
credential_max_age_seconds = 300
pending_capacity = 16
registration_timeout_ms = 4000
{accounts}
[access.introspection]
endpoint = '{sip.HOST}:{http.server_port}'
path = '/introspect'
tenant_header = 'X-Tenant-Id'
basic_secret_ref = 'env:KSIP_TEST_BASIC'
issuer = 'https://issuer.invalid'
audience = 'ksip'
timeout_ms = 2000
trusted_isolated_network = true
[access.push]
parking_host = 'park.invalid'
journal_path = '{root / "push.journal"}'
endpoint = '{sip.HOST}:{gateway.server_port}'
hmac_secret_ref = 'env:KSIP_TEST_PUSH'
timeout_ms = 2000
trusted_isolated_network = true
""")
        env = os.environ.copy()
        env['KSIP_TEST_BASIC'] = sip.BASIC
        env['KSIP_TEST_PUSH'] = sip.PUSH_SECRET
        clients = []
        with (root / 'server.log').open('w+b') as log:
            server = subprocess.Popen([sys.argv[1], '--config', str(cfg)], env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while True:
                    if server.poll() is not None:
                        raise AssertionError('server exited during startup')
                    try:
                        clients.append(sip.Ws(ws_port))
                        break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < deadline, 'server startup timeout'
                        time.sleep(.05)
                clients.append(sip.Ws(ws_port))
                entries = list(TOKENS.items())
                for i, client in enumerate(clients):
                    client.send(registration(IDENTITIES[1-i][0], entries[i][0], seq=10))
                    assert client.recv().startswith('SIP/2.0 403 ')
                    sip.no_pbx(pbx)
                print('PASS cross-identity registration denied', flush=True)
                for client, (token, (user, _, _)) in zip(clients, entries):
                    client.send(registration(user, token))
                pending = {}
                while len(pending) < 2 or any(not item[3] for item in pending.values()):
                    raw, peer = sip.recv_register(pbx)
                    message = raw.decode()
                    assert not sip.fields(message, 'X-authorization-jwt')
                    call_id = sip.fields(message, 'Call-ID')[0]
                    if call_id not in pending:
                        assert not sip.fields(message, 'Authorization')
                        usernames = [u for u in PASSWORDS if u in message]
                        assert len(usernames) == 1
                        nonce = secrets.token_hex(16)
                        pending[call_id] = (message, usernames[0], nonce, False)
                        challenge = f'WWW-Authenticate: Digest realm="pbx.invalid", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
                        pbx.sendto(sip.pbx_reply(message, 401, challenge), peer)
                    else:
                        first, username, nonce, done = pending[call_id]
                        assert not done
                        verify_retry(first, message, username, nonce)
                        contact = sip.fields(message, 'Contact')
                        assert len(contact) == 1
                        pbx.sendto(sip.pbx_reply(message, 200, 'Expires: 60\r\nContact: ' + contact[0].replace('expires=60', 'expires=59') + '\r\n'), peer)
                        pending[call_id] = (first, username, nonce, True)
                for client in clients:
                    assert client.recv().startswith('SIP/2.0 200 ')
                print('PASS simultaneous tenant registrations', flush=True)
                for i, (user, _, tenant) in enumerate(IDENTITIES):
                    invite(pbx, udp, f'{user}.{tenant}', clients[i], clients[1-i])
                for target in ('m-alice.green', 'm-bob.blue'):
                    call_id = secrets.token_hex(8) + '@tenant.invalid'
                    message = parking.pbx_invite(udp, call_id, 'z9hG4bK' + secrets.token_hex(8)).replace('m-alice.blue', target)
                    pbx.sendto(message.encode(), (sip.HOST, udp))
                    result, _ = parking.recv_pbx(pbx, lambda x: x.startswith('SIP/2.0 ') and int(x[8:11]) >= 300 and sip.fields(x, 'Call-ID') == [call_id])
                    assert int(result[8:11]) >= 300
                    for client in clients:
                        quiet(client)
                print('PASS cross-tenant inbound identities denied', flush=True)
            finally:
                for client in clients:
                    client.close()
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
                gateway.shutdown()
                gateway.server_close()
                gateway_thread.join(timeout=5)


if __name__ == '__main__':
    main()
