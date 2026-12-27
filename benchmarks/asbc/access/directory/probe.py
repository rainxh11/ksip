"""Challenge the real proxy, then exercise its confirmed WS binding with SIPp."""
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sys
import threading
import time
from urllib.request import parse_http_list, parse_keqv_list

import access_server_wire as sip
import load
import notifier_failover
import store
import subscriptions as events

LEASE = 6
REALM = "pbx.invalid"


def verify_retry(first, retry, nonce, password, username="m-alice.blue"):
    # Independent PBX verification of the Digest response on the wire.
    def hashed(text):
        return hashlib.sha256(text.encode()).hexdigest()

    def one(text, name):
        value, = sip.fields(text, name)
        return value

    assert one(first, "Call-ID") == one(retry, "Call-ID")
    assert int(one(retry, "CSeq").split()[0]) == int(one(first, "CSeq").split()[0]) + 1
    assert sip.fields(retry, "Via")[0] != sip.fields(first, "Via")[0]
    assert sip.fields(retry, "Contact") == sip.fields(first, "Contact")
    scheme, fields = one(retry, "Authorization").split(" ", 1)
    assert scheme.lower() == "digest"
    parts = parse_http_list(fields)
    auth = parse_keqv_list(parts)
    assert len(parts) == len(auth)
    assert auth["realm"] == REALM and auth["username"] == username
    assert auth["nonce"] == nonce and auth["algorithm"].upper() == "SHA-256"
    assert auth["qop"] == "auth" and auth["nc"] == "00000001" and auth["cnonce"]
    assert auth["uri"] == first.split()[1] == retry.split()[1]
    ha1 = hashed(f"{username}:{REALM}:{password}")
    ha2 = hashed("REGISTER:" + auth["uri"])
    expected = hashed(f"{ha1}:{nonce}:00000001:{auth['cnonce']}:auth:{ha2}")
    assert hmac.compare_digest(expected, auth["response"]), "PBX rejected Digest response"


def reply(ws, seq, allowed, password):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        response = ws.recv()
        assert sip.TOKEN not in response and (not password or password not in response)
        assert not any(sip.fields(response, name) for name in
                       ("Authorization", "Proxy-Authorization", "WWW-Authenticate", "X-authorization-jwt"))
        if response.startswith("SIP/2.0 100 "):
            continue
        assert sip.fields(response, "CSeq") == [f"{seq} REGISTER"], "wrong downstream CSeq"
        code = int(response.split()[1])
        assert code == (200 if allowed else 403), f"unexpected status {code}"
        return code
    raise AssertionError("no final registration decision")


def register(ws, seq, allowed=True):
    password = store.lookup()
    assert bool(password) == allowed
    with socket.socket(type=socket.SOCK_DGRAM) as pbx:
        pbx.bind((sip.HOST, sip.PBX_PORT))
        pbx.settimeout(5)
        ws.send(sip.request("REGISTER", seq))
        ready, _, _ = select.select([ws.sock, pbx], [], [], 5)
        assert ready, "missing registration disposition"
        if pbx in ready:
            raw, peer = sip.recv_register(pbx)
            first = raw.decode()
            assert "m-alice.blue" in first and not sip.fields(first, "Authorization")
            assert sip.TOKEN not in first and (not password or password not in first)
            nonce = secrets.token_hex(16)
            challenge = f'WWW-Authenticate: Digest realm="{REALM}", nonce="{nonce}", algorithm=SHA-256, qop="auth"\r\n'
            pbx.sendto(sip.pbx_reply(first, 401, challenge), peer)
            if allowed:
                raw, source = sip.recv_register(pbx)
                assert source == peer
                retry = raw.decode()
                assert sip.TOKEN not in retry and password not in retry
                verify_retry(first, retry, nonce, password)
                contact, = sip.fields(retry, "Contact")
                pbx.sendto(sip.pbx_reply(retry, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
        else:
            assert not allowed, "local rejection of a valid registration"
        code = reply(ws, seq, allowed, password)
        if not allowed:
            assert not select.select([pbx], [], [], .25)[0], "retry despite disabled credential"
        print(f"PASS REGISTER {seq} final {code}", flush=True)


def outbound(ws):
    with socket.socket(type=socket.SOCK_DGRAM) as pbx:
        pbx.bind((sip.HOST, sip.PBX_PORT))
        pbx.settimeout(4)
        for user in ("101", "999"):
            blocked = sip.request("INVITE", 1, target=f"sip:{user}@local.sip")
            ws.send(blocked)
            if select.select([ws.sock], [], [], .3)[0]:
                denial = ws.recv()
                assert denial.startswith("SIP/2.0 403 ")
                assert sip.fields(denial, "Call-ID") == sip.fields(blocked, "Call-ID")
            events.quiet(pbx)
        print("PASS denied destinations did not reach the PBX")

        cid = secrets.token_hex(8)
        request = sip.request("INVITE", 3, target="sip:100@local.sip", call_id=cid)
        offer = ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=synthetic\r\nc=IN IP4 127.0.0.1\r\n"
                 "t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n")
        answer = offer.replace("40000", "40002")
        ws.send(request.replace("Content-Length: 0\r\n\r\n",
                                f"Content-Type: application/sdp\r\nContent-Length: {len(offer)}\r\n\r\n{offer}"))

        def receive(method):
            raw, peer = pbx.recvfrom(65535)
            message = raw.decode()
            assert message.startswith(method + " ") and peer == (sip.HOST, 5060)
            assert sip.fields(message, "Call-ID") == [cid + "@lab.invalid"]
            assert sip.TOKEN not in message and not sip.fields(message, "Authorization")
            return message, peer

        forwarded, peer = receive("INVITE")
        assert forwarded.startswith("INVITE sip:100@local.sip ") and forwarded.endswith(offer)
        assert sip.fields(forwarded, "Contact") == ["<sip:m-alice@127.0.0.1:5060>"]
        routes = sip.fields(forwarded, "Record-Route")
        assert routes
        extra = "".join(f"Record-Route: {route}\r\n" for route in routes)
        extra += "Contact: <sip:100@127.0.0.1:5090;transport=udp>\r\nContent-Type: application/sdp\r\n"
        pbx.sendto(sip.pbx_reply(forwarded, 200, extra, answer), peer)
        final = sip.receive_final(ws)
        assert final.endswith(answer) and sip.fields(final, "Call-ID") == [cid + "@lab.invalid"]
        assert sip.fields(final, "Contact") == ["<sip:m-alice@127.0.0.1:5060>"]
        route_set = list(reversed(sip.fields(final, "Record-Route")))
        assert route_set
        target = sip.fields(final, "Contact")[0].split("<")[1].split(">")[0]
        dialog = "".join(f"{key}: {sip.fields(final, key)[0]}\r\n" for key in ("From", "To", "Call-ID"))
        dialog += "".join(f"Route: {route}\r\n" for route in route_set)
        for method, seq in (("ACK", 3), ("BYE", 4)):
            ws.send(f"{method} {target} SIP/2.0\r\n"
                    f"Via: SIP/2.0/WS browser.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
                    f"{dialog}CSeq: {seq} {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
            sent, peer = receive(method)
            assert sip.fields(sent, "CSeq") == [f"{seq} {method}"]
        pbx.sendto(sip.pbx_reply(sent, 200), peer)
        assert sip.fields(sip.receive_final(ws), "CSeq") == ["4 BYE"]
        print("PASS outbound SDP offer and answer, ACK and BYE")


def feature_exchange(ws, target):
    with socket.socket(type=socket.SOCK_DGRAM) as notifier:
        notifier.bind((sip.HOST, 5091))
        notifier.settimeout(4)
        ws.send(events.subscribe())
        raw, peer = notifier.recvfrom(16384)
        sent = raw.decode()
        assert sent.startswith("SUBSCRIBE sip:m-alice@local.sip ")
        assert sip.fields(sent, "X-Ksip-User") == ["m-alice"]
        assert sip.fields(sent, "X-Ksip-Tenant") == ["blue"]
        assert sip.fields(sent, "X-Ksip-Service-Token") == [events.SERVICE]
        assert not any(token in sent for token in (sip.TOKEN, "forged", "mallory"))
        # Discard the first datagram. Only the same authenticated transaction
        # can proceed. A fresh branch would create a second server operation.
        retry, retry_peer = notifier.recvfrom(16384)
        assert retry_peer == peer and retry == raw, "changed SUBSCRIBE on retransmission"
        print("PASS lost SUBSCRIBE recovered with identical authenticated datagram")
        route = sip.fields(sent, "Record-Route")[0]
        extra = f"Contact: <sip:m-alice@{sip.HOST}:5091>\r\nExpires: 60\r\nRecord-Route: {route}\r\n"
        notifier.sendto(sip.pbx_reply(sent, 200, extra).replace(b";tag=pbx", b";tag=notifier"), peer)
        response = ws.recv()
        if response.startswith("SIP/2.0 100 "):
            response = ws.recv()
        assert response.startswith("SIP/2.0 200 ") and events.SERVICE not in response
        note = events.notification(sent, route).replace("UDP notifier.invalid", "UDP 127.0.0.1:5091")
        notifier.sendto(note.replace("id=features", "id=other").encode(), peer)
        events.quiet(ws.sock)
        notifier.sendto(note.encode(), peer)
        incoming = ws.recv()
        assert incoming.startswith("NOTIFY ") and incoming.endswith("<features/>")
        assert events.SERVICE not in incoming
        assert sip.fields(incoming, "Call-ID") == sip.fields(sent, "Call-ID")
        ws.send(sip.pbx_reply(incoming, 200).decode())
        for _ in range(4):
            response, source = notifier.recvfrom(16384)
            assert source == peer
            if response.startswith(b"SIP/2.0 200 "):
                assert sip.fields(response.decode(), "CSeq") == ["1 NOTIFY"]
                assert sip.fields(response.decode(), "Call-ID") == sip.fields(sent, "Call-ID")
                break
        else:
            raise AssertionError("missing NOTIFY confirmation")
        print("PASS bound feature subscription, wrong-event denial and NOTIFY")
        notifier_failover.exercise(ws, notifier, native=target != 'kamailio')


@contextmanager
def router(target, combined, limit, *, media_lab=False):
    if target == "kamailio":
        from kamailio.wire import Router
        with Router(credentials=store.lookup, topology=combined, media_lab=media_lab,
                    failover=combined, management=combined) as proxy:
            yield proxy.ws, proxy.process.pid, None, proxy.management_secret
    else:
        with load.access_server(target, limit, store.publish, LEASE, topology=combined,
                                failover=combined, command_token=events.COMMAND if combined else None,
                                service_token=events.SERVICE if combined else None) as state:
            yield (*state, events.COMMAND)


def management_exchange(ws, token):
    events.command(5081, 200, token=token, event=None)
    events.quiet(ws.sock)
    events.command(5081, 200, token=token)
    message = ws.recv()
    assert message.startswith("NOTIFY ")
    assert sip.fields(message, "Event") == ["check-sync"]
    assert token not in message and events.SERVICE not in message
    assert not sip.fields(message, "X-Lab-Binding")
    ws.send(sip.pbx_reply(message, 200).decode())
    print("PASS management event on confirmed WS registration")


@contextmanager
def refresh_while_routing(path, publish=store.publish):
    # A confirmed registration still needs a current upstream credential.
    if not path:
        yield
        return
    stop = threading.Event()
    failures = []

    def refresh():
        try:
            while not stop.wait(LEASE / 3):
                if not publish(path):
                    raise RuntimeError("credential no longer available")
        except Exception as error:
            failures.append(error)

    assert publish(path)
    worker = threading.Thread(target=refresh, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(5)
        assert not worker.is_alive(), "directory refresh did not drain"
    if failures:
        raise failures[0]


def run(target, calls, rate, combined, limit):
    if not __debug__:
        raise RuntimeError("wire checks require assertions")
    assert Path("/.dockerenv").exists() and set(os.listdir("/sys/class/net")) == {"lo"}
    assert target in ("rust", "go", "csharp", "kamailio")
    assert 1 <= limit <= 512
    assert 1 <= calls <= 5000 and 1 <= rate <= 500 and calls / rate <= 45
    store.change(True)
    store.check_scope()
    with router(target, combined, limit) as (ws, pid, path, token):
        if combined:
            events.command(5081, 412, token=token, event=None)
            events.command(5081, 412, token=token)
        ws.sock.settimeout(6)
        register(ws, 1)
        initial = store.lookup()
        time.sleep(1.1)  # Monotonically newer second for the host snapshot.
        store.change(True)
        assert initial != store.lookup()
        if path:
            assert store.publish(path)
            time.sleep(3)
        register(ws, 3)
        print("PASS rotated password verified without restarting the router")
        store.change(False)
        if path:
            assert not store.publish(path)
            time.sleep(LEASE + 1)
        register(ws, 5, False)
        print("PASS disabled account cannot complete a new registration")
        store.change(True)
        if path:
            assert store.publish(path)
            time.sleep(3)
        register(ws, 7)
        assert sip.Introspection.seen == [True] * 4
        print("PASS fresh credentials restored registration")
        with refresh_while_routing(path):
            if combined:
                management_exchange(ws, token)
                feature_exchange(ws, target)
                outbound(ws)
            result = load.measure(ws, pid, target, calls, rate, topology=combined)
            result["combined"] = combined
            result["transactions_per_flow"] = None if target == "kamailio" else limit
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    run(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), bool(int(sys.argv[4])), int(sys.argv[5]))
