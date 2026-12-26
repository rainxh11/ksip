"""Real WS-edge crossed BYE and early UPDATE denial regression, Docker only.

Run with KSIP_BINARY and ACCESS_WASM arguments inside Linux Docker --network none.
All peers, credentials and traffic are synthetic and confined to loopback.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

from access_server_wire import (
    BAD_TOKEN, BASIC, HOST, PASSED, PASSWORD, PBX_PORT, TOKEN, Introspection, Ws,
    check, dialog_request, fields, free_port, pbx_reply, receive_final, register, request,
)


def correlated(reply, request, code):
    assert reply.startswith(f"SIP/2.0 {code} "), reply.split("\r\n", 1)[0]
    for name in ("Via", "From", "To", "Call-ID", "CSeq"):
        assert fields(reply, name) == fields(request, name), f"{code} {name} correlation"


def establish(ws, pbx, early_denial=False):
    invite = request("INVITE", 1, target="sip:100@local.sip")
    ws.send(invite)
    raw, peer = pbx.recvfrom(65535)
    forwarded = raw.decode()
    assert forwarded.startswith("INVITE ")
    call_id, = fields(invite, "Call-ID")
    route, = fields(forwarded, "Record-Route")
    contact = f"sip:peer@{HOST}:{PBX_PORT};transport=udp"
    extras = f"Record-Route: {route}\r\nContact: <{contact}>\r\n"
    if early_denial:
        pbx.sendto(pbx_reply(forwarded, 180, extras), peer)
        for _ in range(8):
            provisional = ws.recv()
            if provisional.startswith("SIP/2.0 180 "):
                break
            assert provisional.startswith("SIP/2.0 100 ")
        else:
            raise AssertionError("no ringing response")
        update = reverse_request("UPDATE", 10, forwarded, provisional, call_id, route, contact=True)
        pbx.sendto(update.encode(), peer)
        incoming = ws.recv()
        assert incoming.startswith("UPDATE ") and fields(incoming, "Call-ID") == [call_id]
        assert fields(incoming, "CSeq") == ["10 UPDATE"]
        ws.send(pbx_reply(incoming, 403).decode())
        raw, source = pbx.recvfrom(65535)
        assert source == peer
        correlated(raw.decode(), update, 403)
        check("early UPDATE handset 403 preserved and correlated")
    pbx.sendto(pbx_reply(forwarded, 200, extras), peer)
    final = receive_final(ws)
    assert fields(final, "Call-ID") == [call_id]
    ws.send(dialog_request("ACK", 1, final, call_id))
    raw, source = pbx.recvfrom(65535)
    assert source == peer and raw.startswith(b"ACK ") and fields(raw.decode(), "Call-ID") == [call_id]
    return forwarded, final, call_id, route, peer


def reverse_request(method, seq, forwarded, final, call_id, route, contact=False):
    target = fields(forwarded, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
    extra = f"Contact: <sip:peer@{HOST}:{PBX_PORT};transport=udp>\r\n" if contact else ""
    return (f"{method} {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK{secrets.token_hex(8)}\r\n"
            f"From: {fields(final, 'To')[0]}\r\nTo: {fields(final, 'From')[0]}\r\n"
            f"Call-ID: {call_id}\r\nCSeq: {seq} {method}\r\nMax-Forwards: 70\r\n"
            f"Route: {route}\r\n{extra}Content-Length: 0\r\n\r\n")


def scenario(ws, pbx, order, handset_status, early, peer_answers_first):
    forwarded, final, call_id, route, peer = establish(ws, pbx, early)
    other_forwarded, other_final, other_id, _, other_peer = establish(ws, pbx)
    assert other_id != call_id
    outgoing = dialog_request("BYE", 2, final, call_id)
    reverse = reverse_request("BYE", 99, forwarded, final, call_id, route)

    def send_pbx():
        pbx.sendto(reverse.encode(), peer)
        incoming = ws.recv()
        assert incoming.startswith("BYE ") and fields(incoming, "Call-ID") == [call_id]
        assert fields(incoming, "CSeq") == ["99 BYE"]
        return incoming

    def send_ws():
        ws.send(outgoing)
        raw, source = pbx.recvfrom(65535)
        assert source == peer and raw.startswith(b"BYE ")
        assert fields(raw.decode(), "Call-ID") == [call_id] and fields(raw.decode(), "CSeq") == ["2 BYE"]
        return raw.decode()

    if order == "pbx-first":
        incoming = send_pbx()
        forwarded_bye = send_ws()
    else:
        forwarded_bye = send_ws()
        incoming = send_pbx()
    def handset_answer():
        ws.send(pbx_reply(incoming, handset_status).decode())
        raw, source = pbx.recvfrom(65535)
        assert source == peer
        correlated(raw.decode(), reverse, handset_status)

    def peer_answer():
        pbx.sendto(pbx_reply(forwarded_bye, 200), peer)
        correlated(ws.recv(), outgoing, 200)

    if peer_answers_first:
        peer_answer()
        handset_answer()
    else:
        handset_answer()
        peer_answer()
    first = "PBX" if peer_answers_first else "handset"
    check(f"{order} crossed BYEs, {first} replied first: handset {handset_status}, peer 200 correlated")

    # The other dialog remains usable after the crossed transaction completes.
    other_bye = dialog_request("BYE", 2, other_final, other_id)
    ws.send(other_bye)
    raw, source = pbx.recvfrom(65535)
    assert source == other_peer and raw.startswith(b"BYE ") and fields(raw.decode(), "Call-ID") == [other_id]
    pbx.sendto(pbx_reply(raw.decode(), 200), other_peer)
    correlated(ws.recv(), other_bye, 200)
    check(f"{order} handset {handset_status}: unrelated dialog teardown")


def main():
    assert Path("/.dockerenv").is_file() and set(os.listdir("/sys/class/net")) == {"lo"}, "Docker --network none required"
    if not __debug__:
        raise SystemExit('assertions must be enabled')
    if len(sys.argv) != 3:
        raise SystemExit("usage: edge_crossed_bye_wire.py KSIP_BINARY ACCESS_WASM")
    with tempfile.TemporaryDirectory(prefix="ksip-crossed-bye-") as tmp:
        root = Path(tmp)
        root.chmod(0o700)
        (root / "policy.wasm").write_bytes(Path(sys.argv[2]).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [{"username": "m-alice.blue", "password": PASSWORD}]}))
        snapshot.chmod(0o600)
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pbx.bind((HOST, PBX_PORT))
        pbx.settimeout(4)
        http = ThreadingHTTPServer((HOST, 0), Introspection)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        udp, ws_port = free_port(socket.SOCK_DGRAM), free_port()
        cfg = root / "server.toml"
        cfg.write_text(f"""[server]
listen = '{HOST}:{udp}'
workers = 1
queue_capacity = 16
[routing]
component = 'policy.wasm'
[application]
domain = 'local.sip'
[websocket]
ws_listen = '{HOST}:{ws_port}'
allowed_origins = []
[access]
hide_via_topology = true
dial_users = ['100']
ws_advertised = '{HOST}:{ws_port}'
advertised = '{HOST}:{udp}'
upstream = '{HOST}:{PBX_PORT}'
allowed_sip_domain = 'local.sip'
upstream_realm = 'pbx.invalid'
credential_snapshot = 'credentials.json'
credential_max_age_seconds = 300
pending_capacity = 16
registration_timeout_ms = 4000
[[access.accounts]]
sip_user = 'm-alice'
identity_name = 'alice'
tenant_code = 'blue'
upstream_username = 'm-alice.blue'
[access.introspection]
endpoint = '{HOST}:{http.server_port}'
path = '/introspect'
tenant_header = 'X-Tenant-Id'
basic_secret_ref = 'env:KSIP_TEST_BASIC'
issuer = 'https://issuer.invalid'
audience = 'ksip'
timeout_ms = 2000
trusted_isolated_network = true
""")
        env = os.environ.copy()
        env['KSIP_TEST_BASIC'] = BASIC
        with (root / 'server.log').open('w+b') as log:
            server = subprocess.Popen([sys.argv[1], '--config', str(cfg)], env=env, stdout=log, stderr=log)
            ws = None
            try:
                deadline = time.monotonic() + 30
                while True:
                    assert server.poll() is None, 'server exited during startup'
                    try:
                        ws = Ws(ws_port)
                        break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < deadline, 'server startup timeout'
                        time.sleep(0.05)
                register(ws, pbx, 1)
                for order in ('pbx-first', 'ws-first'):
                    for status in (200, 403):
                        for peer_first in (False, True):
                            early = order == 'pbx-first' and status == 200 and not peer_first
                            scenario(ws, pbx, order, status, early, peer_first)
            finally:
                if ws:
                    ws.close()
                server.terminate()
                try:
                    server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                http.shutdown()
                thread.join(timeout=3)
                http.server_close()
                assert not thread.is_alive(), 'synthetic HTTP service did not stop'
                pbx.close()
                log.flush()
                log.seek(0)
                output = log.read()
                assert all(secret.encode() not in output for secret in (TOKEN, BAD_TOKEN, PASSWORD, BASIC)), 'credential in server output'
                if sys.exc_info()[0] is None:
                    assert server.returncode in (0, -15), f'server exit {server.returncode}'
    assert not root.exists(), 'temporary files were not removed'
    check('process, sockets, synthetic service and temporary files cleaned up')
    assert len(PASSED) == 18
    print('PASS 18 checks: 8 crossed cases, 8 unrelated dialogs, 1 early UPDATE and cleanup', flush=True)


if __name__ == '__main__':
    main()
