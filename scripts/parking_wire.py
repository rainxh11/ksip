"""Isolated real-process offline mobile parking gate. Never use live services."""
import hashlib
import hmac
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parent))
import access_server_wire as fixture

PUSH_PREFIX = "X-" + os.environ.get("KSIP_TEST_PUSH_NAMESPACE", "Ksip") + "-"

HOST = fixture.HOST
TOKEN = fixture.TOKEN
PASSWORD = fixture.PASSWORD
BASIC = fixture.BASIC
DEVICE = "synthetic-device-1"
PUSH_SECRET = secrets.token_hex(32)
PUSH_TOKEN = secrets.token_hex(24)
PASSES = []


def check(name):
    PASSES.append(name)
    print("PASS", name, flush=True)


class Gateway(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    lock = threading.Lock()
    requests = []
    error = None
    # Optional fault response for a validated, recorded call event only.
    call_reply = None

    def log_message(self, *_):
        pass

    def handle_request(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            assert 0 < size <= 4096
            raw = self.rfile.read(size)
            timestamp = self.headers[PUSH_PREFIX + "Timestamp"]
            nonce = self.headers[PUSH_PREFIX + "Nonce"]
            signature = self.headers[PUSH_PREFIX + "Signature"]
            signed = f"{timestamp}\n{nonce}\n{self.command}\n{self.path}\n".encode() + raw
            assert hmac.compare_digest(hmac.new(PUSH_SECRET.encode(), signed, hashlib.sha256).hexdigest(), signature)
            payload = json.loads(raw)
            with self.lock:
                self.requests.append((self.command, self.path, payload))
            if self.path == "/internal/v1/call-events":
                reply = type(self).call_reply
                response = reply(payload) if reply else (202, b'{"accepted":true,"target_count":1}')
                if response is None:
                    self.close_connection = True
                    return
                status, result = response
                self.send_response(status)
            else:
                assert self.path in ("/internal/v1/push-bindings", "/internal/v1/push-bindings/refresh", "/internal/v1/push-bindings/remove")
                result = b""
                self.send_response(204)
            self.send_header("Content-Length", str(len(result)))
            self.send_header("Connection", "close")
            self.end_headers()
            if result:
                self.wfile.write(result)
        except BaseException as exc:
            with self.lock:
                self.error = exc
            raise

    do_POST = handle_request
    do_PUT = handle_request


def events(kind=None, call_id=None):
    with Gateway.lock:
        if Gateway.error:
            raise AssertionError("gateway request validation failed") from Gateway.error
        items = [body for _, path, body in Gateway.requests if path == "/internal/v1/call-events"]
        return [e for e in items if (kind is None or e.get("event_type") == kind) and (call_id is None or e.get("call_id") == call_id)]


def wait_event(kind, call_id, count=1, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = events(kind, call_id)
        if len(found) >= count:
            return found
        time.sleep(0.02)
    raise AssertionError(f"missing gateway {kind} event")


def wait_binding(timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with Gateway.lock:
            if Gateway.error:
                raise AssertionError("gateway validation failed") from Gateway.error
            if any(path == "/internal/v1/push-bindings" for _, path, _ in Gateway.requests):
                return
        time.sleep(0.02)
    raise AssertionError("missing committed binding publication")


def mobile_register(seq, *, wake=None, full=False, call_id=None, device=DEVICE):
    request = fixture.request("REGISTER", seq, call_id=call_id)
    contact = "Contact: <sip:m-alice@browser.invalid;transport=ws"
    if full:
        contact += f";pn-provider=fcm;pn-prid={PUSH_TOKEN};pn-param=synthetic"
    contact += f'>;+sip.instance="<urn:uuid:{device}>";expires=60\r\n'
    request = request.replace("Contact: <sip:m-alice@browser.invalid;transport=ws>;expires=60\r\n", contact)
    if wake:
        request = request.replace("Content-Length: 0\r\n", f"{PUSH_PREFIX}Push-Wake: {wake}\r\nContent-Length: 0\r\n")
    return request


def register(ws, pbx, seq, *, wake=None, full=False, before_ok=None, device=DEVICE):
    text = mobile_register(seq, wake=wake, full=full, device=device)
    ws.send(text)
    first, peer = pbx.recvfrom(65535)
    first = first.decode()
    assert first.startswith("REGISTER ")
    assert TOKEN not in first and PUSH_TOKEN not in first and not fixture.fields(first, PUSH_PREFIX + "Push-Wake")
    pbx.sendto(fixture.pbx_reply(first, 401, 'WWW-Authenticate: Digest realm="pbx.invalid", nonce="synthetic-nonce", algorithm=SHA-256, qop="auth"\r\n'), peer)
    retry, second = pbx.recvfrom(65535)
    retry = retry.decode()
    assert second == peer and fixture.fields(retry, "Authorization")
    contacts = fixture.fields(retry, "Contact")
    assert len(contacts) == 1 and PUSH_TOKEN not in contacts[0]
    if before_ok:
        before_ok()
    pbx.sendto(fixture.pbx_reply(retry, 200, f"Contact: {contacts[0]}\r\n"), peer)
    result = ws.recv()
    assert result.startswith("SIP/2.0 200 ")
    return text


def pbx_invite(port, call_id, branch):
    target = f"sip:m-alice.blue@park.invalid:{port}"
    return (f"INVITE {target} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{fixture.PBX_PORT};branch={branch};rport\r\n"
            f"From: <sip:caller@pbx.invalid>;tag=caller\r\nTo: <{target}>\r\nCall-ID: {call_id}\r\n"
            f"CSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:caller@{HOST}:{fixture.PBX_PORT}>\r\nContent-Length: 0\r\n\r\n")


def pbx_cancel(invite):
    result = invite.replace("INVITE ", "CANCEL ", 1).replace("CSeq: 1 INVITE", "CSeq: 1 CANCEL")
    return result.replace(f"Contact: <sip:caller@{HOST}:{fixture.PBX_PORT}>\r\n", "")


def pbx_non2xx_ack(invite, response):
    ack = invite.replace("INVITE ", "ACK ", 1).replace("CSeq: 1 INVITE", "CSeq: 1 ACK")
    original_to = fixture.fields(invite, "To")[0]
    final_to = fixture.fields(response, "To")[0]
    ack = ack.replace("To: " + original_to + "\r\n", "To: " + final_to + "\r\n")
    return ack.replace(f"Contact: <sip:caller@{HOST}:{fixture.PBX_PORT}>\r\n", "")

def recv_pbx(pbx, predicate, timeout=6):
    seen = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pbx.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            raw, peer = pbx.recvfrom(65535)
        except socket.timeout:
            break
        value = raw.decode()
        seen.append((value.split("\r\n", 1)[0], fixture.fields(value, "CSeq")))
        if predicate(value):
            return value, peer
    raise AssertionError(f"expected PBX SIP message was not received; observed {seen}")


def status_for(code, method, call_id):
    return lambda x: x.startswith(f"SIP/2.0 {code} ") and fixture.fields(x, "CSeq") == [f"1 {method}"] and fixture.fields(x, "Call-ID") == [call_id]


def ws_expect_no_invite(ws, duration=0.7):
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        ws.sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            message = ws.recv()
        except socket.timeout:
            break
        assert not message.startswith("INVITE "), "unexpected late INVITE"
    ws.sock.settimeout(4)


def pbx_in_dialog(method, response, sequence, pbx):
    contact = fixture.fields(response, "Contact")
    route = fixture.fields(response, "Record-Route")
    assert len(contact) == 1 and len(route) == 1
    uri = contact[0].split("<", 1)[1].split(">", 1)[0]
    return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {HOST}:{fixture.PBX_PORT};branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
            f"From: {fixture.fields(response, 'From')[0]}\r\nTo: {fixture.fields(response, 'To')[0]}\r\n"
            f"Call-ID: {fixture.fields(response, 'Call-ID')[0]}\r\nCSeq: {sequence} {method}\r\n"
            f"Max-Forwards: 70\r\nRoute: {route[0]}\r\nContent-Length: 0\r\n\r\n")


def ws_bye(branch, ws_200):
    uri = fixture.fields(branch, "Contact")[0].split("<", 1)[1].split(">", 1)[0]
    route = fixture.fields(branch, "Record-Route")[0]
    return (f"BYE {uri} SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
            f"From: {fixture.fields(ws_200, 'To')[0]}\r\nTo: {fixture.fields(ws_200, 'From')[0]}\r\n"
            f"Call-ID: {fixture.fields(branch, 'Call-ID')[0]}\r\nCSeq: 2 BYE\r\nMax-Forwards: 70\r\n"
            f"Route: {route}\r\nContent-Length: 0\r\n\r\n")


def main():
    if not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("run only inside Docker --network none")
    if len(sys.argv) != 3:
        raise SystemExit("usage: parking_wire.py KSIP_BINARY POLICY_COMPONENT")
    with tempfile.TemporaryDirectory(prefix="ksip-parking-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        (root / "policy.wasm").write_bytes(Path(sys.argv[2]).read_bytes())
        snapshot = root / "credentials.json"
        snapshot.write_text(json.dumps({"version": 1, "created_at_unix": int(time.time()), "accounts": [{"username": "m-alice.blue", "password": PASSWORD}]}))
        snapshot.chmod(0o600)
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pbx.bind((HOST, fixture.PBX_PORT))
        pbx.settimeout(5)
        introspection = ThreadingHTTPServer((HOST, 0), fixture.Introspection)
        gateway = ThreadingHTTPServer((HOST, 0), Gateway)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (introspection, gateway)]
        for thread in threads:
            thread.start()
        udp, ws_port = fixture.free_port(socket.SOCK_DGRAM), fixture.free_port()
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
upstream = '{HOST}:{fixture.PBX_PORT}'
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
endpoint = '{HOST}:{introspection.server_port}'
path = '/introspect'
tenant_header = 'X-Tenant-Id'
basic_secret_ref = 'env:KSIP_TEST_BASIC'
issuer = 'https://issuer.invalid'
audience = 'ksip'
timeout_ms = 2000
trusted_isolated_network = true
[access.push]
parking_host = 'park.invalid'
journal_path = '{root / 'push.journal'}'
endpoint = '{HOST}:{gateway.server_port}'
hmac_secret_ref = 'env:KSIP_TEST_PUSH'
timeout_ms = 2000
trusted_isolated_network = true
""")
        env = os.environ.copy()
        env["KSIP_TEST_BASIC"] = BASIC
        env["KSIP_TEST_PUSH"] = PUSH_SECRET
        clients = []
        with (root / "server.log").open("w+b") as log:
            server = subprocess.Popen([sys.argv[1], "--config", str(config)], env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while True:
                    if server.poll() is not None:
                        raise AssertionError("server exited during startup")
                    try:
                        ws = fixture.Ws(ws_port)
                        clients.append(ws)
                        break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < deadline
                        time.sleep(0.05)
                register(ws, pbx, 1, full=True)
                wait_binding()
                check("authenticated mobile registration and journaled binding publication")
                ws.close(); clients.remove(ws)
                time.sleep(0.5)
                first_id = secrets.token_hex(8) + "@parking.invalid"
                first = pbx_invite(udp, first_id, "z9hG4bK-first")
                pbx.sendto(first.encode(), (HOST, udp))
                ringing, _ = recv_pbx(pbx, status_for(180, "INVITE", first_id))
                assert ";tag=" in fixture.fields(ringing, "To")[0]
                wait_event("invite", first_id)
                check("offline INVITE returns tagged 180 after committed wake intent")
                pbx.sendto(first.encode(), (HOST, udp))
                duplicate, _ = recv_pbx(pbx, status_for(180, "INVITE", first_id))
                assert duplicate == ringing
                assert len(events("invite", first_id)) == 1
                check("duplicate INVITE replays 180 without duplicate push")
                pbx.sendto(pbx_cancel(first).encode(), (HOST, udp))
                recv_pbx(pbx, status_for(200, "CANCEL", first_id))
                terminated, _ = recv_pbx(pbx, status_for(487, "INVITE", first_id))
                pbx.sendto(pbx_non2xx_ack(first, terminated).encode(), (HOST, udp))
                wait_event("cancel", first_id)
                second = fixture.Ws(ws_port); clients.append(second)
                marker = hashlib.sha256(first_id.encode()).hexdigest()
                duplicate_register = register(second, pbx, 2, wake=marker)
                ws_expect_no_invite(second)
                second.send(duplicate_register)
                assert second.recv().startswith("SIP/2.0 200 ")
                fixture.no_pbx(pbx)
                assert len(events("invite", first_id)) == 1
                check("CANCEL wins over late authenticated registration and duplicate REGISTER")
                second.close(); clients.remove(second)
                time.sleep(0.5)
                call_id = secrets.token_hex(8) + "@parking.invalid"
                invite = pbx_invite(udp, call_id, "z9hG4bK-second")
                pbx.sendto(invite.encode(), (HOST, udp))
                recv_pbx(pbx, status_for(180, "INVITE", call_id))
                wait_event("invite", call_id)
                wrong = fixture.Ws(ws_port); clients.append(wrong)
                register(wrong, pbx, 70, wake=hashlib.sha256(call_id.encode()).hexdigest(), full=True, device="synthetic-other-device")
                ws_expect_no_invite(wrong)
                wrong.close(); clients.remove(wrong)
                time.sleep(0.5)
                check("different authenticated device cannot claim parked branch")
                third = fixture.Ws(ws_port); clients.append(third)
                register(third, pbx, 3, wake=hashlib.sha256(call_id.encode()).hexdigest())
                branch = third.recv()
                assert branch.startswith("INVITE ") and fixture.fields(branch, "Call-ID") == [call_id]
                assert len(fixture.fields(branch, "Via")) == 2
                ws_expect_no_invite(third, 0.3)
                ws_180 = fixture.pbx_reply(branch, 180).decode()
                third.send(ws_180)
                recv_pbx(pbx, status_for(180, "INVITE", call_id))
                rr = fixture.fields(branch, "Record-Route")
                assert len(rr) == 1
                ws_200 = fixture.pbx_reply(branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {rr[0]}\r\n").decode()
                third.send(ws_200)
                accepted, _ = recv_pbx(pbx, status_for(200, "INVITE", call_id))
                ack = pbx_in_dialog("ACK", accepted, 1, pbx)
                pbx.sendto(ack.encode(), (HOST, udp))
                delivered = third.recv()
                assert delivered.startswith("ACK ") and fixture.fields(delivered, "Call-ID") == [call_id]
                third.send(ws_bye(branch, ws_200))
                bye, peer = recv_pbx(pbx, lambda x: x.startswith("BYE ") and fixture.fields(x, "Call-ID") == [call_id])
                pbx.sendto(fixture.pbx_reply(bye, 200), peer)
                assert third.recv().startswith("SIP/2.0 200 ")
                assert len(events("invite", call_id)) == 1
                check("next clean parked call relays 200, ACK and BYE across real WS and UDP")
                third.close(); clients.remove(third)
                time.sleep(0.5)

                # No registration arrives before the monotonic 30-second bound.
                expired_id = secrets.token_hex(8) + "@parking.invalid"
                expired = pbx_invite(udp, expired_id, "z9hG4bK-timeout")
                started = time.monotonic()
                pbx.sendto(expired.encode(), (HOST, udp))
                recv_pbx(pbx, status_for(180, "INVITE", expired_id)); wait_event("invite", expired_id)
                timeout_response, _ = recv_pbx(pbx, status_for(504, "INVITE", expired_id), timeout=35)
                elapsed = time.monotonic() - started
                assert 29 <= elapsed < 35, f"unexpected wait duration {elapsed:.2f}s"
                pbx.sendto(pbx_non2xx_ack(expired, timeout_response).encode(), (HOST, udp))
                wait_event("cancel", expired_id)
                sixth = fixture.Ws(ws_port); clients.append(sixth)
                register(sixth, pbx, 6, wake=hashlib.sha256(expired_id.encode()).hexdigest())
                ws_expect_no_invite(sixth)
                assert len(events("invite", expired_id)) == 1
                check("30-second expiry prevents late registration from reviving branch")
                fixture.call(sixth, pbx, "next clean authenticated call after expiry")
                PASSES.append("next clean authenticated call after expiry")
                sixth.close(); clients.remove(sixth)
                time.sleep(0.5)

                # Cancel while the authenticated REGISTER is awaiting PBX 200.
                race_id = secrets.token_hex(8) + "@parking.invalid"
                race = pbx_invite(udp, race_id, "z9hG4bK-reg-race")
                pbx.sendto(race.encode(), (HOST, udp))
                recv_pbx(pbx, status_for(180, "INVITE", race_id)); wait_event("invite", race_id)
                fourth = fixture.Ws(ws_port); clients.append(fourth)
                def cancel_before_registration_commit():
                    pbx.sendto(pbx_cancel(race).encode(), (HOST, udp))
                    recv_pbx(pbx, status_for(200, "CANCEL", race_id))
                    terminated, _ = recv_pbx(pbx, status_for(487, "INVITE", race_id))
                    pbx.sendto(pbx_non2xx_ack(race, terminated).encode(), (HOST, udp))
                    wait_event("cancel", race_id)
                register(fourth, pbx, 4, wake=hashlib.sha256(race_id.encode()).hexdigest(), before_ok=cancel_before_registration_commit)
                ws_expect_no_invite(fourth)
                assert len(events("invite", race_id)) == 1
                check("CANCEL during REGISTER challenge prevents post-commit branch")
                fourth.close(); clients.remove(fourth)
                time.sleep(0.5)

                # Native CANCEL must wait for remote provisional; a late 2xx
                # that wins the race is forwarded and remains an ACKable dialog.
                late_id = secrets.token_hex(8) + "@parking.invalid"
                late = pbx_invite(udp, late_id, "z9hG4bK-late-final")
                pbx.sendto(late.encode(), (HOST, udp))
                recv_pbx(pbx, status_for(180, "INVITE", late_id)); wait_event("invite", late_id)
                fifth = fixture.Ws(ws_port); clients.append(fifth)
                register(fifth, pbx, 5, wake=hashlib.sha256(late_id.encode()).hexdigest())
                late_branch = fifth.recv()
                assert late_branch.startswith("INVITE ")
                pbx.sendto(pbx_cancel(late).encode(), (HOST, udp))
                recv_pbx(pbx, status_for(200, "CANCEL", late_id))
                fifth.sock.settimeout(0.25)
                try:
                    premature = fifth.recv()
                    raise AssertionError("unexpected message before branch provisional: " + premature.split("\r\n", 1)[0])
                except socket.timeout:
                    pass
                finally:
                    fifth.sock.settimeout(4)
                fifth.send(fixture.pbx_reply(late_branch, 180).decode())
                recv_pbx(pbx, status_for(180, "INVITE", late_id))
                cancel = fifth.recv()
                assert cancel.startswith("CANCEL ") and fixture.fields(cancel, "Call-ID") == [late_id]
                fifth.send(fixture.pbx_reply(cancel, 200).decode())
                rr = fixture.fields(late_branch, "Record-Route")
                late_ok = fixture.pbx_reply(late_branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {rr[0]}\r\n").decode()
                fifth.send(late_ok)
                accepted, _ = recv_pbx(pbx, status_for(200, "INVITE", late_id))
                pbx.sendto(pbx_in_dialog("ACK", accepted, 1, pbx).encode(), (HOST, udp))
                assert fifth.recv().startswith("ACK ")
                fifth.send(ws_bye(late_branch, late_ok))
                bye, peer = recv_pbx(pbx, lambda x: x.startswith("BYE ") and fixture.fields(x, "Call-ID") == [late_id])
                pbx.sendto(fixture.pbx_reply(bye, 200), peer)
                assert fifth.recv().startswith("SIP/2.0 200 ")
                assert len(events("invite", late_id)) == 1
                check("CANCEL waits for remote provisional and late 200 remains ACKable")
                fifth.close(); clients.remove(fifth)
                time.sleep(0.5)

                # A canceled wait releases its wait quota immediately, even
                # while native SIP transactions remain for retransmissions.
                sequential_ids = []
                for n in range(6):
                    seq_id = secrets.token_hex(8) + "@parking.invalid"
                    seq = pbx_invite(udp, seq_id, f"z9hG4bK-sequential-{n}")
                    pbx.sendto(seq.encode(), (HOST, udp))
                    recv_pbx(pbx, status_for(180, "INVITE", seq_id)); wait_event("invite", seq_id)
                    pbx.sendto(pbx_cancel(seq).encode(), (HOST, udp))
                    recv_pbx(pbx, status_for(200, "CANCEL", seq_id))
                    terminated, _ = recv_pbx(pbx, status_for(487, "INVITE", seq_id))
                    pbx.sendto(pbx_non2xx_ack(seq, terminated).encode(), (HOST, udp))
                    wait_event("cancel", seq_id)
                    sequential_ids.append(seq_id)
                check("six sequential canceled waits reuse the same AoR quota immediately")

                # Four actual simultaneous waits are permitted; a fifth is
                # rejected without a wake and the retained SIP state stays bounded.
                quota_calls = []
                for n in range(4):
                    quota_id = secrets.token_hex(8) + "@parking.invalid"
                    quota = pbx_invite(udp, quota_id, f"z9hG4bK-quota-{n}")
                    pbx.sendto(quota.encode(), (HOST, udp))
                    recv_pbx(pbx, status_for(180, "INVITE", quota_id)); wait_event("invite", quota_id)
                    quota_calls.append((quota_id, quota))
                rejected_id = secrets.token_hex(8) + "@parking.invalid"
                rejected = pbx_invite(udp, rejected_id, "z9hG4bK-quota-full")
                pbx.sendto(rejected.encode(), (HOST, udp))
                unavailable, _ = recv_pbx(pbx, status_for(503, "INVITE", rejected_id))
                pbx.sendto(pbx_non2xx_ack(rejected, unavailable).encode(), (HOST, udp))
                time.sleep(0.3)
                assert not events("invite", rejected_id), "quota rejection emitted push"
                for quota_id, quota in quota_calls:
                    pbx.sendto(pbx_cancel(quota).encode(), (HOST, udp))
                    recv_pbx(pbx, status_for(200, "CANCEL", quota_id))
                    terminated, _ = recv_pbx(pbx, status_for(487, "INVITE", quota_id))
                    pbx.sendto(pbx_non2xx_ack(quota, terminated).encode(), (HOST, udp))
                    wait_event("cancel", quota_id)
                check("four concurrent waits admitted; excess wait denied without push")
                completed = [first_id, call_id, expired_id, race_id, late_id] + sequential_ids + [item[0] for item in quota_calls]
                for candidate in completed:
                    wait_event("cancel", candidate)
                time.sleep(0.3)
                for candidate in completed:
                    assert len(events("invite", candidate)) == 1, "duplicate wake intent"
                    assert len(events("cancel", candidate)) == 1, "duplicate cancel intent"
                check("one wake and one cancellation effect per completed parked call")
            finally:
                for client in clients:
                    client.close()
                server.terminate()
                try:
                    server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill(); server.wait()
                introspection.shutdown(); gateway.shutdown()
                for thread in threads:
                    thread.join(timeout=3)
                introspection.server_close(); gateway.server_close(); pbx.close()
                log.flush(); log.seek(0)
                output = log.read()
                assert all(secret.encode() not in output for secret in (TOKEN, PASSWORD, BASIC, PUSH_SECRET, PUSH_TOKEN)), "secret in server logs"
                if server.returncode not in (0, -15):
                    raise AssertionError(f"server exit {server.returncode}; log: {output.decode(errors='replace')[-3000:]}")
        print(f"PASS {len(PASSES)} isolated parking scenarios", flush=True)


if __name__ == "__main__":
    main()
