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
import store

LEASE = 6
REALM = "pbx.invalid"


def verify_retry(first, retry, nonce, password):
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
    assert auth["realm"] == REALM and auth["username"] == "m-alice.blue"
    assert auth["nonce"] == nonce and auth["algorithm"].upper() == "SHA-256"
    assert auth["qop"] == "auth" and auth["nc"] == "00000001" and auth["cnonce"]
    assert auth["uri"] == first.split()[1] == retry.split()[1]
    ha1 = hashed(f"m-alice.blue:{REALM}:{password}")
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


@contextmanager
def router(target):
    if target == "kamailio":
        from kamailio.wire import Router
        with Router(credentials=store.lookup) as proxy:
            yield proxy.ws, proxy.process.pid, None
    else:
        with load.access_server(target, 256, store.publish, LEASE) as state:
            yield state


@contextmanager
def refresh_while_routing(path):
    # A confirmed registration still needs a current upstream credential.
    if not path:
        yield
        return
    stop = threading.Event()
    failures = []

    def refresh():
        try:
            while not stop.wait(LEASE / 3):
                if not store.publish(path):
                    raise RuntimeError("credential no longer available")
        except Exception as error:
            failures.append(error)

    assert store.publish(path)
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


def run(target, calls, rate):
    if not __debug__:
        raise RuntimeError("wire checks require assertions")
    assert Path("/.dockerenv").exists() and set(os.listdir("/sys/class/net")) == {"lo"}
    assert target in ("rust", "go", "csharp", "kamailio")
    assert 1 <= calls <= 5000 and 1 <= rate <= 500 and calls / rate <= 45
    store.change(True)
    store.check_scope()
    with router(target) as (ws, pid, path):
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
            result = load.measure(ws, pid, target, calls, rate)
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    run(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))
