"""No-push opt-in Via privacy wire gate. Run only in network-none Docker."""
from access_server_wire import *

class CheckedWs(Ws):
    def recv(self):
        message = super().recv()
        if not message.startswith("SIP/2.0 "):
            vias = fields(message, "Via")
            assert len(vias) == 1 and "," not in vias[0], "private Via reached websocket"
        return message

class CheckedPbx(socket.socket):
    def recvfrom(self, *args, **kwargs):
        data, peer = super().recvfrom(*args, **kwargs)
        if not data.startswith((b"SIP/2.0 ", b"REGISTER ")):
            vias = fields(data.decode(), "Via")
            assert len(vias) == 1 and "," not in vias[0], "private Via reached PBX"
        return data, peer

def topology_inbound_invite(ws, pbx, server_port):
    call_id = secrets.token_hex(8) + "@lab.invalid"
    branch = "z9hG4bK-" + secrets.token_hex(8)
    original = (f"INVITE sip:m-alice@{HOST}:{server_port} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch={branch}\r\n"
                f"From: <sip:caller@local.sip>;tag=caller\r\nTo: <sip:m-alice.blue@local.sip>\r\nCall-ID: {call_id}\r\n"
                f"CSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:caller@{HOST}:{PBX_PORT};transport=udp>\r\nContent-Length: 0\r\n\r\n")
    peer = (HOST, server_port)
    hostile = original.replace("Max-Forwards:", "Record-Route: <sip:hop1.invalid;lr>, <sip:hop2.invalid;lr>\r\nMax-Forwards:")
    pbx.sendto(hostile.encode(), peer)
    ws.sock.settimeout(0.4)
    try:
        ws.recv()
        raise AssertionError("PBX multihop initial route reached websocket")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)
    check("unsupported PBX multihop route rejected")
    pbx.sendto(original.encode(), peer)
    incoming = ws.recv()
    assert incoming.startswith("INVITE ")
    routes = fields(incoming, "Record-Route")
    assert len(routes) == 1 and routes[0].startswith("<sip:r") and "@" in routes[0]
    ws.send(pbx_reply(incoming, 200, f"Record-Route: {routes[0]}\r\nContact: <sip:m-alice@browser.invalid;transport=ws>\r\n").decode())
    while True:
        response, _ = pbx.recvfrom(65535)
        if response.startswith(b"SIP/2.0 200 "):
            break
    response = response.decode()
    target = fields(response, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
    route = fields(response, "Record-Route")[0]
    assert route.startswith("<sip:r") and "@" in route
    from_header, to_header = fields(response, "From")[0], fields(response, "To")[0]
    def dialog(method, seq):
        return (f"{method} {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{PBX_PORT};branch=z9hG4bK-{secrets.token_hex(8)}\r\n"
                f"From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {call_id}\r\nCSeq: {seq} {method}\r\n"
                f"Max-Forwards: 70\r\nRoute: {route}\r\nContent-Length: 0\r\n\r\n")
    pbx.sendto(dialog("ACK", 1).encode(), peer)
    assert ws.recv().startswith("ACK ")
    forged = dialog("BYE", 2).replace(route, route.replace("<sip:r", "<sip:x", 1))
    pbx.sendto(forged.encode(), peer)
    ws.sock.settimeout(0.4)
    try:
        ws.recv()
        raise AssertionError("forged PBX route reached websocket")
    except socket.timeout:
        pass
    finally:
        ws.sock.settimeout(4)
    check("forged PBX route alias denied")
    pbx.sendto(dialog("BYE", 2).encode(), peer)
    bye = ws.recv()
    assert bye.startswith("BYE ")
    ws.send(pbx_reply(bye, 200).decode())
    assert pbx.recvfrom(65535)[0].startswith(b"SIP/2.0 200 ")
    check("topology preserves PBX-originated INVITE and teardown")


def topology_concurrent_dialogs(ws, pbx):
    """Exercise real aliases, including a valid token from the wrong dialog."""
    active = []
    for user in ("private-a", "private-b"):
        invite = request("INVITE", 1, target="sip:100@local.sip")
        ws.send(invite)
        raw, peer = pbx.recvfrom(65535)
        forwarded = raw.decode()
        assert forwarded.startswith("INVITE ")
        assert "browser.invalid" not in forwarded
        visible, = fields(forwarded, "Record-Route")
        target = f"sip:{user}@{HOST}:{PBX_PORT};transport=udp"
        pbx.sendto(pbx_reply(forwarded, 200, f"Record-Route: {visible}\r\nContact: <{target}>\r\n"), peer)
        response = receive_final(ws)
        assert target not in response
        call_id, = fields(response, "Call-ID")
        assert fields(invite, "Call-ID") == [call_id]
        route, = fields(response, "Record-Route")
        assert route.startswith("<sip:r")
        ws.send(dialog_request("ACK", 1, response, call_id))
        ack, sender = pbx.recvfrom(65535)
        assert sender == peer and ack.decode().startswith(f"ACK {target} SIP/2.0\r\n")
        assert not fields(ack.decode(), "Route")
        active.append((response, call_id, route, target, peer))
    # Outlive both INVITE transactions. Only the dialogs should keep their
    # route aliases usable once the 32-second response window has closed.
    time.sleep(33)
    response, call_id, route, _, _ = active[0]
    other = active[1][2]
    assert route != other
    for invalid, label in (
        (other, "valid alias from a different active dialog"),
        (f"{route}, {route}", "loop through a repeated route"),
        (f"{route}\r\nRoute: {other}", "second Route header"),
    ):
        bye = dialog_request("BYE", 2, response, call_id)
        assert fields(bye, "Route") == [route]
        ws.send(bye.replace(route, invalid))
        no_pbx(pbx)
        check(label + " refused")
    for response, call_id, _, target, peer in active:
        ws.send(dialog_request("BYE", 2, response, call_id))
        raw, sender = pbx.recvfrom(65535)
        bye = raw.decode()
        assert sender == peer and bye.startswith(f"BYE {target} SIP/2.0\r\n")
        assert fields(bye, "Call-ID") == [call_id] and not fields(bye, "Route")
        pbx.sendto(pbx_reply(bye, 200), peer)
        assert fields(receive_final(ws), "Call-ID") == [call_id]
    check("both dialogs restore their private contacts after INVITE transaction expiry")


def topology_cancel(ws, pbx):
    invite = request("INVITE", 31, target="sip:100@local.sip")
    ws.send(invite)
    raw, peer = pbx.recvfrom(65535)
    forwarded = raw.decode()
    assert forwarded.startswith("INVITE ")
    pbx.sendto(pbx_reply(forwarded, 180), peer)
    while not ws.recv().startswith("SIP/2.0 180 "):
        pass
    cancel = invite.replace("INVITE sip:", "CANCEL sip:", 1).replace("CSeq: 31 INVITE", "CSeq: 31 CANCEL")
    cancel = "\r\n".join(line for line in cancel.split("\r\n") if not line.lower().startswith("contact:"))
    ws.send(cancel)
    raw, source = pbx.recvfrom(65535)
    assert source == peer and raw.startswith(b"CANCEL ")
    pbx.sendto(pbx_reply(raw.decode(), 200), peer)
    pbx.sendto(pbx_reply(forwarded, 487), peer)
    for _ in range(5):
        if ws.recv().startswith("SIP/2.0 487 "):
            break
    else:
        raise AssertionError("no final INVITE failure")
    ack, _ = pbx.recvfrom(65535)
    assert ack.startswith(b"ACK ")
    check("topology preserves CANCEL and non-2xx ACK")


def topology_digest_retry(ws, pbx):
    invite = request("INVITE", 41, target="sip:100@local.sip")
    ws.send(invite)
    raw, peer = pbx.recvfrom(65535)
    forwarded = raw.decode()
    challenge = pbx_reply(forwarded, 401, 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n')
    pbx.sendto(challenge, peer)
    ack, _ = pbx.recvfrom(65535)
    assert ack.startswith(b"ACK ")
    retry, _ = pbx.recvfrom(65535)
    assert retry.startswith(b"INVITE ") and fields(retry.decode(), "CSeq") == ["42 INVITE"]
    assert fields(retry.decode(), "Authorization")
    initial_routes = fields(forwarded, "Record-Route")
    assert len(initial_routes) == 1 and initial_routes[0].startswith("<sip:r")
    assert fields(retry.decode(), "Record-Route") == initial_routes, "retry changed route alias"
    final_wire = pbx_reply(retry.decode(), 200, f"Record-Route: {fields(retry.decode(), 'Record-Route')[0]}\r\nContact: <sip:opaque@{HOST}:{PBX_PORT};transport=udp>\r\n")
    forged = final_wire.replace(b"Call-ID:", b"Via: SIP/2.0/UDP evil.invalid;branch=z9hG4bK-evil\r\nCall-ID:")
    pbx.sendto(forged, peer)
    wrong_route = final_wire.replace(b"Record-Route: <sip:r", b"Record-Route: <sip:x", 1)
    assert wrong_route != final_wire
    pbx.sendto(wrong_route, peer)
    pbx.sendto(final_wire, peer)
    final = receive_final(ws)
    assert fields(final, "CSeq") == ["41 INVITE"]
    assert fields(final, "Via") == fields(invite, "Via"), "original browser Via was not restored"
    call_id = fields(final, "Call-ID")[0]
    ws.send(dialog_request("ACK", 41, final, call_id))
    ack, _ = pbx.recvfrom(65535)
    assert ack.startswith(b"ACK ")
    route = fields(final, "Record-Route")[0]
    assert route.startswith("<sip:r") and "@" in route, "missing opaque route alias"
    valid_bye = dialog_request("BYE", 42, final, call_id)
    forged_bye = valid_bye.replace(route, route.replace("<sip:r", "<sip:x", 1))
    ws.send(forged_bye)
    deadline = time.monotonic() + 0.4
    try:
        while time.monotonic() < deadline:
            pbx.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                unexpected, cancel_peer = pbx.recvfrom(65535)
            except socket.timeout:
                break
            if unexpected.startswith(b"CANCEL "):
                pbx.sendto(pbx_reply(unexpected.decode(), 200), cancel_peer)
                continue
            raise AssertionError("forged route leaked " + unexpected.decode().split(" ", 1)[0])
    finally:
        pbx.settimeout(4)
    check("forged WS route alias denied")
    ws.send(valid_bye)
    bye, _ = pbx.recvfrom(65535)
    assert bye.startswith(b"BYE ")
    pbx.sendto(pbx_reply(bye.decode(), 200), peer)
    assert receive_final(ws).startswith("SIP/2.0 200 ")
    check("topology preserves authenticated retry, ACK and teardown")


def main():
    if not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("run in Docker --network none")
    if len(sys.argv) != 3:
        raise SystemExit("usage: topology_wire.py KSIP_BINARY POLICY_COMPONENT")
    with tempfile.TemporaryDirectory(prefix="ksip-topology-wire-") as tmp:
        root = Path(tmp)
        os.chmod(root, 0o700)
        (root / "policy.wasm").write_bytes(Path(sys.argv[2]).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [{"username": "m-alice.blue", "password": PASSWORD}]}))
        snapshot.chmod(0o600)
        pbx = CheckedPbx(socket.AF_INET, socket.SOCK_DGRAM)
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
        env["KSIP_TEST_BASIC"] = BASIC
        with (root / "server.log").open("w+b") as log:
            server = subprocess.Popen([sys.argv[1], "--config", str(cfg)], env=env, stdout=log, stderr=log)
            client = None
            try:
                deadline = time.monotonic() + 30
                while True:
                    if server.poll() is not None:
                        raise AssertionError("server exited during startup")
                    try:
                        client = CheckedWs(ws_port)
                        break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < deadline
                        time.sleep(0.05)
                check("websocket handshake")
                client.send(request("REGISTER", 1, BAD_TOKEN))
                assert client.recv().startswith("SIP/2.0 403 ")
                no_pbx(pbx)
                check("inactive token denied before PBX")
                register(client, pbx, 1)
                hostile = request("INVITE", 17, target="sip:100@local.sip").replace(
                    "Max-Forwards:", "Record-Route: <sip:hop1.invalid;lr>, <sip:hop2.invalid;lr>\r\nMax-Forwards:")
                client.send(hostile)
                no_pbx(pbx)
                check("unsupported multihop initial route rejected")
                topology_concurrent_dialogs(client, pbx)
                call(client, pbx, "topology INVITE, 2xx ACK and BYE", hold=True)
                for order in ("pbx-first", "ws-first"):
                    call(client, pbx, f"{order} crossed BYEs restore their own private Via branches", crossed=order)
                topology_inbound_invite(client, pbx, udp)
                topology_cancel(client, pbx)
                topology_digest_retry(client, pbx)
            finally:
                if client:
                    client.close()
                server.terminate()
                try:
                    server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                http.shutdown()
                thread.join(timeout=3)
                http.server_close()
                pbx.close()
                log.flush()
                log.seek(0)
                output = log.read()
                assert all(secret.encode() not in output for secret in (TOKEN, BAD_TOKEN, PASSWORD, BASIC)), "credential in server output"
                assert server.returncode in (0, -15), f"server exit {server.returncode}"
        check("server logs do not contain synthetic credentials")
        check("opt-in topology hides lower Via hops in both directions")
        print(f"PASS {len(PASSED)} topology-profile scenarios", flush=True)

if __name__ == "__main__":
    main()
