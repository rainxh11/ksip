"""Black-box signed hot swap. Observe only legal responses and service counts."""
import select
import socket
import time
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from check_call import CALLER, ROUTER, counts, request, wait_for, SENTINEL
from pressure import identifier, response


class TLSObserver(BaseHTTPRequestHandler):
    events = []

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        assert 0 < size < 1048576 and self.client_address[0] == ROUTER[0]
        body = self.rfile.read(size)
        for value in (SENTINEL, b"billing.internal", b"/allow", b"ksip_service"):
            assert value not in body
        for resource in json.loads(body)["resourceSpans"]:
            for group in resource["scopeSpans"]:
                for span in group["spans"]:
                    assert len(self.events) < 32
                    self.events.append(span)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_):
        pass


def run(sock, control):
    active = {}
    sent = {102: 0, 165: 0, 160: 0, 161: 0, 162: 0, 166: 0, 133: 0}

    def command(step):
        control.sendall(step)
        assert control.recv(1) == b"+"

    def start(user):
        key = identifier()
        active[key] = user, time.monotonic()
        sent[user] += 1
        request(sock, user, key, "INVITE")

    def finish():
        key, code, tag = response(sock)
        if code < 200:
            return None
        user, began = active.pop(key)
        request(sock, user, key, "ACK", tag)
        return user, code, began

    def once(user):
        assert not active
        start(user)
        while True:
            item = finish()
            if item:
                return item[1]

    with HTTPServer((CALLER, 4318), TLSObserver) as sink:
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        assert once(166) == 403
        wait_for(lambda: any(s["name"] == "ksip.wasm.invoke" for s in TLSObserver.events))
        sink.shutdown()
    observed = [s for s in TLSObserver.events if s["name"].startswith(("ksip.service.", "ksip.wasi."))]
    assert [s["name"] for s in observed] == ["ksip.wasi.http"]
    attrs = {a["key"]: a["value"]["stringValue"] for a in observed[0]["attributes"]}
    assert attrs["ksip.io_bytes"] == "5" and attrs["ksip.io_outcome"] == "1"
    assert attrs["ksip.generation"] == "1" and int(attrs["ksip.transaction_id"]) > 0
    print("PASS direct encrypted GET, redacted native span and no business-operation inference")
    assert once(160) == 480
    command(b"b")
    time.sleep(.2)
    assert once(160) == 480
    print("PASS invalid signature preserved generation 1")
    before = counts()
    command(b"a")
    deadline = time.monotonic() + 20
    switched = None
    crossing = set()
    next_pair = next_marker = 0
    # Maintain slow direct and deferred requests during compilation. A fast
    # managed GET reports the active policy and keeps the independent pool busy.
    while switched is None or active:
        now = time.monotonic()
        assert now < deadline, ("activation timeout", len(active))
        if switched is None and now >= next_pair:
            start(102)
            start(165)
            next_pair = now + .20
        if switched is None and now >= next_marker:
            start(160)
            next_marker = now + .045
        if not select.select([sock], [], [], .005)[0]:
            continue
        item = finish()
        if not item:
            continue
        user, code, began = item
        if user == 160:
            assert code in (480, 486), item
            if code == 486 and switched is None:
                switched = time.monotonic()
        elif user == 102:
            assert code == 500, item
        else:
            assert user == 165 and code in (480, 486), item
        if switched and began < switched and (user, code) in ((102, 500), (165, 480)):
            crossing.add(user)
    after = counts()
    assert crossing == {102, 165}, crossing
    assert after["slow"] - before["slow"] == sent[102] + sent[165]
    print("PASS generation 2 active before generation 1 completed direct and deferred waits",
          sent[102], sent[165])
    assert once(160) == 486
    before = counts()
    assert once(161) == 403
    assert counts()["requests"] == before["requests"]
    assert once(162) == 500
    assert counts()["requests"] == before["requests"] + 1
    start(133)
    key, = active
    request(sock, 133, key, "INVITE")
    while active:
        item = finish()
        if item:
            assert item[1] == 500, item
    print("PASS pre-attempt fallback once, post-attempt failure without replay")
    command(b"r")
    deadline = time.monotonic() + 20
    while (result := once(160)) != 480:
        assert result == 486 and time.monotonic() < deadline
        time.sleep(.05)
    assert once(161) == 403
    print("PASS signed rollback generation 3")
    before = counts()
    start(102)
    start(165)
    wait_for(lambda: counts()["slow"] == before["slow"] + 2, .25)
    command(b"v")
    while active:
        item = finish()
        if item:
            assert item[1] == 500, item
    refused = counts()
    assert once(160) == 500
    assert counts()["requests"] == refused["requests"]
    assert counts("172.29.77.13")["requests"] == 0
    print("PASS SIGUSR1 cancelled active waits and prevented subsequent egress")


with socket.socket(type=socket.SOCK_DGRAM) as udp:
    udp.bind((CALLER, 5061))
    udp.settimeout(3)
    with socket.create_connection((ROUTER[0], 15200), timeout=3) as signal:
        run(udp, signal)
