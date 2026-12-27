"""Isolated real WS/UDP feature-event scenarios, with real registration proof.

Run in Linux Docker --network none. Uses only synthetic fixtures and credentials.
The policy route grant is deliberately different from the physical notifier.
"""
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import json
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import access_server_wire as wire

HOST = wire.HOST
CONTACT = "sip:m-alice@browser.invalid;transport=ws"
SERVICE = secrets.token_hex(32)
COMMAND = secrets.token_hex(32)


def quiet(sock, seconds=0.12):
    sock.settimeout(seconds)
    try:
        sock.recv(65535)
        raise AssertionError("unexpected traffic")
    except socket.timeout:
        pass
    finally:
        sock.settimeout(4)


def subscribe(target="m-alice", seq=1, call=None, tag=None, route=None, expires=60,
              event="as-feature-event;id=features", contact=CONTACT, body=""):
    call = call or secrets.token_hex(12)
    uri = f"sip:{target}@local.sip" if route is None else target
    to = f"<sip:{target}@local.sip>" if route is None else tag[1]
    source = "<sip:m-alice@local.sip>;tag=client" if route is None else tag[0]
    return (f"SUBSCRIBE {uri} SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-{secrets.token_hex(12)}\r\n"
            f"From: {source}\r\nTo: {to}\r\nCall-ID: {call}\r\nCSeq: {seq} SUBSCRIBE\r\n"
            f"Contact: <{contact}>\r\nMax-Forwards: 70\r\nEvent: {event}\r\nExpires: {expires}\r\n"
            + (f"Route: {route}\r\n" if route else "")
            + ("Content-Type: application/x-as-feature-event+xml\r\n" if body else "")
            + f"X-Ksip-Service-Token: forged\r\nX-Ksip-Tenant: red\r\nX-Ksip-User: mallory\r\n"
            + f"X-authorization-jwt: {wire.TOKEN}\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}")


def notification(sent, route, seq=1, state="active;expires=50", tag="notifier", body="<features/>"):
    return (f"NOTIFY {CONTACT} SIP/2.0\r\nVia: SIP/2.0/UDP notifier.invalid;branch=z9hG4bK-{secrets.token_hex(12)}\r\n"
            f"From: {wire.fields(sent, 'To')[0]};tag={tag}\r\nTo: {wire.fields(sent, 'From')[0]}\r\n"
            f"Call-ID: {wire.fields(sent, 'Call-ID')[0]}\r\nCSeq: {seq} NOTIFY\r\n"
            f"Max-Forwards: 70\r\nRoute: {route}\r\nEvent: as-feature-event;id=features\r\n"
            f"Subscription-State: {state}\r\nContent-Type: application/x-as-feature-event+xml\r\n"
            f"X-Ksip-Service-Token: {SERVICE}\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}")


def accepted(ws, notifier, target="m-alice", expires=60, early=False, reuse_call=None):
    request = subscribe(target=target, expires=expires, call=reuse_call)
    if reuse_call:
        request = request.replace(";tag=client", ";tag=replacement")
    ws.send(request)
    sent, peer = notifier.recvfrom(16384)
    sent = sent.decode()
    assert sent.startswith(f"SUBSCRIBE sip:{target}@local.sip ")
    assert wire.fields(sent, "X-Ksip-Service-Token") == [SERVICE]
    assert wire.fields(sent, "X-Ksip-Tenant") == ["blue"]
    assert wire.fields(sent, "X-Ksip-User") == ["m-alice"]
    assert wire.TOKEN not in sent and "forged" not in sent and "mallory" not in sent
    assert len(wire.fields(sent, "Via")) == 2
    route = wire.fields(sent, "Record-Route")[0]
    # Native transaction dedup while the policy result / notifier final is pending.
    ws.send(request)
    quiet(notifier)
    if early:
        note = notification(sent, route)
        notifier.sendto(note.encode(), peer)
        incoming = ws.recv()
        assert incoming.startswith("NOTIFY ") and SERVICE not in incoming
        ws.send(wire.pbx_reply(incoming, 200).decode())
        assert notifier.recvfrom(16384)[0].startswith(b"SIP/2.0 200 ")
    extras = (f"Contact: <sip:{target}@{HOST}:{notifier.getsockname()[1]}>\r\n"
              f"Expires: {expires}\r\nRecord-Route: {route}\r\n")
    answer = wire.pbx_reply(sent, 200, extras).replace(b";tag=pbx", b";tag=notifier")
    notifier.sendto(answer, peer)
    reply = ws.recv()
    assert reply.startswith("SIP/2.0 200 ") and SERVICE not in reply
    assert wire.fields(reply, "Via") == wire.fields(request, "Via")
    # Reliable source retransmission receives a cached response without a new effect.
    ws.send(request)
    assert ws.recv() == reply
    quiet(notifier)
    return sent, peer, route, reply


def command(port, expected, *, method="POST", user="m-alice", event="check-sync", token=COMMAND):
    conn = HTTPConnection(HOST, port, timeout=4)
    try:
        payload = {"Id": user}
        if event is not None:
            payload["CommandText"] = event
        body = json.dumps(payload, separators=(",", ":"))
        conn.request(method, "/v1/registration" if event is None else "/v1/notify", body, {
            "Content-Type": "application/json", "Authorization": "Bearer " + token})
        response = conn.getresponse()
        assert response.status == expected, (response.status, expected)
        assert response.read(128) in (b"", b"Queued", b"No active contact", b"Registered")
    finally:
        conn.close()


def operator_checks(port, ws, outsider, notifier, pbx):
    command(port, 400, token=SERVICE, event=None)
    command(port, 400, user="m-alice.red", event=None)
    command(port, 200, event=None)
    quiet(ws.sock)
    quiet(pbx)
    wire.check("registration lookup checked the account without sending SIP")
    command(port, 400, token=SERVICE)
    command(port, 400, method="GET")
    command(port, 400, user="m-alice.red")
    command(port, 400, event="check-sync\r\nRoute: <sip:bad.invalid>")
    quiet(ws.sock)
    wire.check("command rejects reused service token, method, foreign identity and header injection")
    command(port, 200)
    incoming = ws.recv()
    assert incoming.startswith(f"NOTIFY {CONTACT} SIP/2.0\r\n")
    assert wire.fields(incoming, "Event") == ["check-sync"]
    assert wire.fields(incoming, "To") == ["<sip:m-alice@local.sip>"]
    assert wire.fields(incoming, "CSeq") == ["1 NOTIFY"]
    assert all(secret not in incoming for secret in (SERVICE, COMMAND, wire.TOKEN))
    quiet(outsider.sock)
    quiet(notifier)
    quiet(pbx)
    wire.check("operator command reached only the confirmed flow")
    reply = wire.pbx_reply(incoming, 200).decode()
    outsider.send(reply)
    ws.send(reply.replace("1 NOTIFY", "2 NOTIFY"))
    time.sleep(1.05)
    command(port, 200, event=None)
    command(port, 412)
    quiet(ws.sock)
    ws.send(reply)
    quiet(pbx)
    command(port, 200)
    second = ws.recv()
    assert second.startswith(f"NOTIFY {CONTACT} SIP/2.0\r\n")
    assert wire.fields(incoming, "Call-ID") != wire.fields(second, "Call-ID")
    ws.send(wire.pbx_reply(second, 200).decode())
    command(port, 412)
    quiet(ws.sock)
    wire.check("only a correlated final releases the pending command and the rate limit survives completion")


def exercise(ws, outsider, notifier, pbx, server, ws_port, command_port):
    command(command_port, 412, event=None)
    command(command_port, 412)
    quiet(ws.sock)
    wire.check("operator command and lookup need an active registration")
    ws.send(subscribe())
    assert ws.recv().startswith("SIP/2.0 403 ")
    quiet(notifier)
    wire.check("unauthenticated feature request denied")
    registration_call = secrets.token_hex(10)
    wire.register(ws, pbx, 1, call_id=registration_call)
    operator_checks(command_port, ws, outsider, notifier, pbx)
    wire.call(ws, pbx, label="call, hold, refresh and REFER NOTIFY retain call owner with features enabled", hold=True)
    for bad in [subscribe(event="presence"), subscribe(target="m-other"),
                subscribe(target="m-alice.red"), subscribe(contact="sip:other@browser.invalid"),
                subscribe(expires=3601), subscribe(event="as-feature-event;id=one;id=two")]:
        ws.send(bad)
        assert ws.recv().startswith("SIP/2.0 403 ")
        quiet(notifier)
    wire.check("presence, cross-account, cross-tenant, Contact and malformed event denied")
    sent, peer, route, answer = accepted(ws, notifier)
    assert peer[1] != wire.PBX_PORT
    quiet(pbx)
    wire.check("sanitized feature grant uses separate host notifier; transaction replay cached")
    note = notification(sent, route)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wrong:
        wrong.bind((HOST, 0))
        wrong.sendto(note.encode(), peer)
        quiet(ws.sock)
    notifier.sendto(note.replace(";tag=client", ";tag=forged").encode(), peer)
    quiet(ws.sock)
    notifier.sendto(note.replace("id=features", "id=other").encode(), peer)
    quiet(ws.sock)
    wire.check("wrong notifier source, dialog tag and event cannot reach browser")
    notifier.sendto(note.encode(), peer)
    incoming = ws.recv()
    assert incoming.startswith("NOTIFY ") and SERVICE not in incoming
    assert wire.fields(incoming, "Via")[0].startswith("SIP/2.0/WS ")
    outsider.send(wire.pbx_reply(incoming, 200).decode())
    quiet(notifier)
    notifier.sendto(note.encode(), peer)
    quiet(ws.sock, 0.65)
    ws.send(wire.pbx_reply(incoming, 200).decode())
    notify_answer = notifier.recvfrom(16384)[0]
    assert notify_answer.startswith(b"SIP/2.0 200 ")
    notifier.sendto(note.encode(), peer)
    assert notifier.recvfrom(16384)[0] == notify_answer
    quiet(ws.sock)
    wire.check("NOTIFY uses exact WS owner, response correlation and UDP replay cache")
    notifier.sendto(notification(sent, route, seq=1).encode(), peer)
    quiet(ws.sock)
    wire.check("stale NOTIFY CSeq denied")
    refresh = subscribe(target=f"sip:m-alice@{HOST}:{notifier.getsockname()[1]}", seq=2,
                        call=wire.fields(sent, "Call-ID")[0],
                        tag=(wire.fields(answer, "From")[0], wire.fields(answer, "To")[0]),
                        route=route, expires=0)
    ws.send(refresh)
    stopped, _ = notifier.recvfrom(16384)
    stopped = stopped.decode()
    notifier.sendto(wire.pbx_reply(stopped, 200, f"Expires: 0\r\nContact: <sip:m-alice@{HOST}:{notifier.getsockname()[1]}>\r\n"), peer)
    assert ws.recv().startswith("SIP/2.0 200 ")
    terminal = notification(sent, route, seq=2, state="terminated;reason=deactivated")
    notifier.sendto(terminal.encode(), peer)
    incoming = ws.recv()
    assert incoming.startswith("NOTIFY ")
    ws.send(wire.pbx_reply(incoming, 200).decode())
    terminal_answer = notifier.recvfrom(16384)[0]
    notifier.sendto(terminal.encode(), peer)
    assert notifier.recvfrom(16384)[0] == terminal_answer
    wire.check("Expires zero and terminal NOTIFY release dialog and preserve replay")
    accepted(ws, notifier, target="m-alice.blue", early=True)
    wire.check("tenant-qualified target and NOTIFY before SUBSCRIBE final")
    # Registration refresh changes the proof revision. Existing watches cannot
    # inherit the new revision or follow a replacement flow.
    stale, peer, route, _ = accepted(ws, notifier)
    wire.register(ws, pbx, 2, call_id=registration_call)
    notifier.sendto(notification(stale, route).encode(), peer)
    quiet(ws.sock)
    wire.check("registration revision refresh invalidates existing subscriptions")
    short, peer, short_route, short_answer = accepted(ws, notifier, expires=1)
    # Lose the renewal. A transaction can live longer than the watch it refreshes.
    renewal = subscribe(target=f"sip:m-alice@{HOST}:{notifier.getsockname()[1]}", seq=2,
                        call=wire.fields(short, "Call-ID")[0],
                        tag=(wire.fields(short_answer, "From")[0], wire.fields(short_answer, "To")[0]),
                        route=short_route, expires=60)
    ws.send(renewal)
    first, source = notifier.recvfrom(16384)
    assert source == peer and wire.fields(first.decode(), "CSeq") == ["2 SUBSCRIBE"]
    assert notifier.recvfrom(16384) == (first, source)
    quiet(notifier, 1.3)
    wire.check("lost renewal retries only while the subscription is live")
    notifier.sendto(notification(short, short_route).encode(), peer)
    quiet(ws.sock)
    wire.check("subscription lifetime expiration prevents NOTIFY delivery")
    if "--timers" in sys.argv:
        # The expired renewal still owes its client a transaction timeout.
        # A different dialog may reuse that Call-ID before the timeout fires.
        fresh, fresh_peer, fresh_route, _ = accepted(
            ws, notifier, reuse_call=wire.fields(short, "Call-ID")[0])
        renewal_timed_out = False
        pending = subscribe()
        ws.send(pending)
        first, _ = notifier.recvfrom(16384)
        repeated, _ = notifier.recvfrom(16384)
        assert first == repeated
        deadline = time.monotonic() + 34
        ws.sock.settimeout(0.1)
        while True:
            assert time.monotonic() < deadline, "native transaction did not time out"
            notifier.settimeout(0.05)
            try:
                assert notifier.recvfrom(16384)[0] == first
            except socket.timeout:
                pass
            try:
                timeout = ws.recv()
                assert timeout.startswith("SIP/2.0 408 ")
                if wire.fields(timeout, "Call-ID") == wire.fields(short, "Call-ID"):
                    assert not renewal_timed_out and wire.fields(timeout, "CSeq") == ["2 SUBSCRIBE"]
                    renewal_timed_out = True
                    continue
                assert wire.fields(timeout, "Call-ID") == wire.fields(pending, "Call-ID")
                break
            except socket.timeout:
                pass
        notifier.settimeout(4)
        ws.sock.settimeout(4)
        assert timeout.startswith("SIP/2.0 408 ")
        ws.send(pending)
        assert ws.recv() == timeout
        quiet(notifier)
        wire.check("native UDP retransmission, transaction timeout and cached timeout response")
        assert renewal_timed_out
        notifier.sendto(notification(fresh, fresh_route).encode(), fresh_peer)
        incoming = ws.recv()
        assert incoming.startswith("NOTIFY ") and ";tag=replacement" in incoming
        ws.send(wire.pbx_reply(incoming, 200).decode())
        assert notifier.recvfrom(16384)[0].startswith(b"SIP/2.0 200 ")
        wire.check("expired renewal timeout preserves the replacement subscription")
    for _ in range(7 if "--timers" in sys.argv else 8):
        accepted(ws, notifier)
    ws.send(subscribe())
    assert ws.recv().startswith("SIP/2.0 403 ")
    quiet(notifier)
    wire.check("per-flow subscription quota includes live watches")
    ws.close()
    time.sleep(0.1)
    replacement = wire.Ws(ws_port)
    try:
        notifier.sendto(notification(stale, route, seq=8).encode(), peer)
        quiet(replacement.sock)
        replacement.send(subscribe())
        assert replacement.recv().startswith("SIP/2.0 403 ")
        command(command_port, 412)
        quiet(replacement.sock)
        wire.check("disconnect cannot rebind subscription or operator command to a new WS flow")
    finally:
        replacement.close()
    assert server.poll() is None


def main():
    if not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("run in Linux Docker --network none")
    binary, component = sys.argv[1:3]
    with tempfile.TemporaryDirectory(prefix="ksip-features-") as folder:
        root = Path(folder)
        root.chmod(0o700)
        (root / "policy.wasm").write_bytes(Path(component).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [{"username": "m-alice.blue", "password": wire.PASSWORD}]}))
        snapshot.chmod(0o600)
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pbx.bind((HOST, wire.PBX_PORT))
        pbx.settimeout(4)
        notifier = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        notifier.bind((HOST, 0))
        notifier.settimeout(4)
        http = ThreadingHTTPServer((HOST, 0), wire.Introspection)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        udp, ws_port, feature_port = wire.free_port(socket.SOCK_DGRAM), wire.free_port(), wire.free_port(socket.SOCK_DGRAM)
        command_port = wire.free_port()
        while command_port == ws_port:
            command_port = wire.free_port()
        config = root / "server.toml"
        config.write_text(f"""[server]
listen = '{HOST}:{udp}'
workers = 1
queue_capacity = 16
[routing]
component = 'policy.wasm'
{"profile = 'csharp-access'" if os.getenv("KSIP_TEST_CSHARP_ACCESS") == "1" else ""}
[application]
domain = 'local.sip'
[websocket]
ws_listen = '{HOST}:{ws_port}'
allowed_origins = []
[access]
dial_users = ['100']
ws_advertised = '{HOST}:{ws_port}'
advertised = '{HOST}:{udp}'
upstream = '{HOST}:{wire.PBX_PORT}'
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
[access.feature_events]
listen = '{HOST}:{feature_port}'
notifier = '{HOST}:{notifier.getsockname()[1]}'
service_token_ref = 'env:KSIP_TEST_FEATURE_TOKEN'
trusted_isolated_network = true
[access.feature_events.command]
listen = '{HOST}:{command_port}'
token_ref = 'env:KSIP_TEST_COMMAND'
sip_user = 'm-alice'
tenant_code = 'blue'
""")
        env = dict(os.environ, KSIP_TEST_BASIC=wire.BASIC, KSIP_TEST_FEATURE_TOKEN=SERVICE,
                   KSIP_TEST_COMMAND=COMMAND)
        with (root / "server.log").open("w+b") as log:
            server = subprocess.Popen([binary, "--config", str(config)], env=env, stdout=log, stderr=log)
            clients = []
            try:
                deadline = time.monotonic() + 30
                while True:
                    assert server.poll() is None, "server exited at startup"
                    try:
                        ws = wire.Ws(ws_port)
                        clients.append(ws)
                        outsider = wire.Ws(ws_port)
                        clients.append(outsider)
                        break
                    except OSError:
                        assert time.monotonic() < deadline
                        time.sleep(0.05)
                exercise(ws, outsider, notifier, pbx, server, ws_port, command_port)
            finally:
                for ws in clients:
                    ws.close()
                server.terminate()
                server.wait(timeout=8)
                http.shutdown()
                pbx.close()
                notifier.close()
                log.seek(0)
                contents = log.read()
                assert all(v.encode() not in contents for v in (SERVICE, COMMAND, wire.TOKEN, wire.PASSWORD, wire.BASIC)), "secret in server log"
                wire.check("host-only service token and authentication secrets absent from server logs")
    print(json.dumps({"scenarios": len(wire.PASSED), "clean": True}))


if __name__ == "__main__":
    main()
