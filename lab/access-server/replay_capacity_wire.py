"""Isolated real-server REGISTER replay-capacity wire acceptance.

Run in Linux Docker with --network none: python3 lab/access-server/
replay_capacity_wire.py KSIP_BINARY POLICY_COMPONENT. The binary must be the
Alpine build with browser-edge and the policy must target 127.0.0.1:5090.
Only synthetic identities and loopback services are used.
"""

import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import access_server_wire as wire


def stop_http(server, thread):
    server.shutdown()
    thread.join(timeout=3)
    server.server_close()
    assert not thread.is_alive(), "HTTP fixture failed to stop"


def stop_process(server):
    if server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=8)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=4)


def register(ws, pbx, call_id, seq, user="m-alice"):
    request = wire.request("REGISTER", seq, call_id=call_id)
    if user != "m-alice":
        request = request.replace("m-alice", user)
    ws.send(request)
    grant(pbx, user)
    response = ws.recv()
    assert response.startswith("SIP/2.0 200 "), "REGISTER did not succeed"
    assert wire.fields(response, "Call-ID") == [f"{call_id}@lab.invalid"]
    assert wire.fields(response, "CSeq") == [f"{seq} REGISTER"]
    assert "browser.invalid" in response
    assert wire.TOKEN not in response and wire.PASSWORD not in response


def grant(pbx, user):
    raw, peer = wire.recv_register(pbx)
    first = raw.decode()
    assert first.startswith("REGISTER ")
    assert f"{user}.blue" in first
    assert not wire.fields(first, "X-authorization-jwt")
    assert wire.TOKEN not in first and wire.PASSWORD not in first
    pbx.sendto(wire.pbx_reply(first, 401, 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n'), peer)
    raw, retry_peer = wire.recv_register(pbx)
    retry = raw.decode()
    assert retry_peer == peer and wire.fields(retry, "Authorization")
    assert wire.fields(first, "CSeq") != wire.fields(retry, "CSeq")
    assert wire.TOKEN not in retry and wire.PASSWORD not in retry
    contacts = wire.fields(retry, "Contact")
    assert len(contacts) == 1
    pbx.sendto(wire.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contacts[0].replace('expires=60', 'expires=59')}\r\n"), peer)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: replay_capacity_wire.py KSIP_BINARY POLICY_COMPONENT")
    if not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("run inside Docker with --network none")
    if not __debug__:
        raise SystemExit("assertions must be enabled")

    with tempfile.TemporaryDirectory(prefix="ksip-replay-capacity-") as tmp, ExitStack() as stack:
        root = Path(tmp)
        os.chmod(root, 0o700)
        (root / "policy.wasm").write_bytes(Path(sys.argv[2]).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [
            {"username": f"{user}.blue", "password": wire.PASSWORD} for user in ("m-alice", "alice")
        ]}))
        snapshot.chmod(0o600)
        pbx = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        pbx.bind((wire.HOST, wire.PBX_PORT))
        pbx.settimeout(4)
        http = ThreadingHTTPServer((wire.HOST, 0), wire.Introspection)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        stack.callback(stop_http, http, thread)
        gateway = ThreadingHTTPServer((wire.HOST, 0), wire.PushGateway)
        gateway_thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        gateway_thread.start()
        stack.callback(stop_http, gateway, gateway_thread)
        udp, ws_port = wire.free_port(socket.SOCK_DGRAM), wire.free_port()
        config = root / "server.toml"
        config.write_text(f"""[server]
listen = '{wire.HOST}:{udp}'
workers = 1
queue_capacity = 16
[routing]
component = 'policy.wasm'
[application]
domain = 'local.sip'
[websocket]
ws_listen = '{wire.HOST}:{ws_port}'
allowed_origins = []
[access]
dial_users = ['100']
ws_advertised = '{wire.HOST}:{ws_port}'
advertised = '{wire.HOST}:{udp}'
upstream = '{wire.HOST}:{wire.PBX_PORT}'
allowed_sip_domain = 'local.sip'
upstream_realm = 'pbx.invalid'
credential_snapshot = 'credentials.json'
credential_max_age_seconds = 300
# Keep the transaction cache above the registrar replay-history limit.
pending_capacity = 64
registration_timeout_ms = 4000
[[access.accounts]]
sip_user = 'm-alice'
identity_name = 'alice'
tenant_code = 'blue'
upstream_username = 'm-alice.blue'
[[access.accounts]]
sip_user = 'alice'
identity_name = 'alice'
tenant_code = 'blue'
upstream_username = 'alice.blue'
[access.introspection]
endpoint = '{wire.HOST}:{http.server_port}'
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
endpoint = '{wire.HOST}:{gateway.server_port}'
hmac_secret_ref = 'env:KSIP_TEST_PUSH'
timeout_ms = 2000
trusted_isolated_network = true
""")
        env = os.environ.copy()
        env.update(KSIP_TEST_BASIC=wire.BASIC, KSIP_TEST_PUSH=wire.PUSH_SECRET)
        log = stack.enter_context((root / "server.log").open("w+b"))
        server = subprocess.Popen([sys.argv[1], "--config", str(config)], env=env, stdout=log, stderr=log)
        stack.callback(stop_process, server)
        deadline = time.monotonic() + 30
        while True:
            assert server.poll() is None, "server exited during startup"
            try:
                client = wire.Ws(ws_port)
                break
            except (OSError, ConnectionError):
                assert time.monotonic() < deadline, "server startup timeout"
                time.sleep(0.05)
        stack.callback(client.close)

        ids = [secrets.token_hex(12) for _ in range(17)]
        assert len(set(ids)) == 17
        for call_id in ids[:16]:
            register(client, pbx, call_id, 1)
        print("PASS 16 distinct Call-IDs forwarded and accepted", flush=True)

        rejected = wire.request("REGISTER", 1, call_id=ids[16])
        seen = len(wire.self_checks())
        client.send(rejected)
        ready, _, _ = select.select([pbx, client.sock], [], [], 4)
        if pbx in ready:
            # Complete the older release's upstream exchange to identify its
            # client-facing failure without disclosing any SIP headers.
            grant(pbx, "m-alice")
            status = client.recv().split(" ", 2)[1]
            raise AssertionError("overflow reached PBX, client status " +
                                 (status if status.isdigit() else "invalid"))
        failure = client.recv()
        assert failure.startswith("SIP/2.0 503 "), "17th Call-ID was not rejected with 503"
        assert wire.fields(failure, "Call-ID") == [f"{ids[16]}@lab.invalid"]
        assert wire.fields(failure, "CSeq") == ["1 REGISTER"]
        wire.no_pbx(pbx)
        assert wire.self_checks()[seen:] == [True], "overflow did not authenticate once"
        client.send(rejected)
        duplicate = client.recv()
        assert len(wire.self_checks()) == seen + 1, "cached failure repeated introspection"
        assert duplicate == failure, "retransmission did not receive cached failure"
        wire.no_pbx(pbx)
        print("PASS overflow and exact retransmission rejected without upstream traffic", flush=True)

        register(client, pbx, ids[0], 2)
        print("PASS existing Call-ID refreshed at capacity", flush=True)
        # A different authorized SIP alias is a different registrar principal.
        other = wire.Ws(ws_port)
        stack.callback(other.close)
        register(other, pbx, secrets.token_hex(12), 1, user="alice")
        print("PASS separate AoR registered", flush=True)
        assert wire.PushGateway.error is None, "synthetic push gateway validation failed"
        stop_process(server)
        assert server.returncode in (0, -15), f"server exit {server.returncode}"
        log.flush()
        log.seek(0)
        output = log.read()
        assert all(secret.encode() not in output for secret in (wire.TOKEN, wire.PASSWORD, wire.BASIC, wire.PUSH_SECRET)), "credential in server log"


if __name__ == "__main__":
    main()
