"""SIP and external-request evidence. No credentials or persistent captures."""
from collections import Counter
import csv
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from uuid import uuid4

sys.path.insert(0, "/decoder")
from check import decode, SENTINEL

CONTROL = os.environ.get("CONTROL") == "1"
OUTAGE = os.environ.get("OUTAGE") == "1"
LIVE = os.environ.get("LIVE") == "1"
frames, batches = [], []
CALLER = "172.29.78.20"
UPSTREAM = socket.inet_aton("172.29.78.11")
ROUTER = ("172.29.78.10", 5060)
DOMAIN = "sip.lab.invalid" if CONTROL else "lab.invalid"
observations = []
spans = []
errors = []


class TraceSink(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            assert self.path == "/v1/traces"
            size = int(self.headers["Content-Length"])
            assert 0 < size < 1048576
            body = self.rfile.read(size)
            assert SENTINEL not in body and b"billing.internal" not in body
            if LIVE:
                assert len(batches) < 256
                batches.append(body)
            for resource in json.loads(body)["resourceSpans"]:
                for scope in resource["scopeSpans"]:
                    spans.extend(span["name"] for span in scope["spans"])
        except Exception as exc:
            errors.append(type(exc).__name__)
            self.send_error(400)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_):
        pass


def receive(sock):
    while True:
        try:
            data, peer = sock.recvfrom(65535)
            assert peer[0] == ROUTER[0]
            record = decode(data, expected_call=None)
            if LIVE:
                assert len(frames) < 128
                frames.append(data)
            assert record[2] == b"\x11"
            body = record[15]
            assert b"billing.internal" not in body
            cid = re.search(rb"(?im)^call-id: *([^\r\n]+)", body).group(1).decode()
            meth = re.search(rb"(?im)^cseq: *\d+ +(\w+)", body).group(1).decode()
            observations.append((cid, record[4], meth, body.startswith(b"SIP/2.0")))
        except OSError:
            return
        except Exception as exc:
            errors.append(type(exc).__name__)


def wait_for(predicate, seconds=2):
    deadline = time.monotonic() + seconds
    while not predicate():
        assert not errors, errors
        if time.monotonic() >= deadline:
            raise AssertionError("condition timed out")
        time.sleep(.005)


def upstream(cid):
    return Counter(method for key, dst, method, response in observations
                   if key == cid and dst == UPSTREAM and not response)


def call(user, *, timings=None):
    cid = uuid4().hex + "@lab.invalid"
    xml = Path("/call.xml").read_text().replace("sip.lab.invalid", DOMAIN)
    xml = xml.replace("sip:100@", f"sip:{user}@").replace("z9hG4bK-", "z9hG4bK-" + cid[:12])
    xml = xml.replace("tag=caller-", "tag=caller-" + cid[:12])
    if timings is not None:
        xml = xml.replace('start_txn="invite"', 'start_txn="invite" start_rtd="true"')
        xml = xml.replace('rrs="true"', 'rrs="true" rtd="true"')
    Path("call.xml").write_text(xml)
    result = subprocess.run(["sipp", f"{ROUTER[0]}:5060", "-sf", "call.xml", "-i", CALLER,
                             "-p", "5061", "-cid_str", cid, "-nostdin", "-m", "1", "-r", "10",
                             "-timeout", "10s", "-timeout_error"] +
                            (["-trace_rtt", "-rtt_freq", "1"] if timings is not None else []),
                            capture_output=True, timeout=15)
    assert result.returncode == 0, ("SIPp failure", user, result.returncode)
    if timings is not None:
        path, = Path(".").glob("call_*_rtt.csv")
        with path.open() as stream:
            row, = csv.DictReader(stream, delimiter=";")
            timings.append(float(row["response_time_ms"]))
        path.unlink()
    if OUTAGE:
        print(f"PASS {user} SIPp and Asterisk with both collectors unavailable")
        return cid
    wait_for(lambda: upstream(cid)["BYE"] >= 1)
    assert upstream(cid) == {"INVITE": 1, "ACK": 1, "BYE": 1}, upstream(cid)
    if timings is None:
        print(f"PASS {user} SIPp, Asterisk and three downstream requests")
    return cid


def counts(host="172.29.77.10"):
    with urllib.request.urlopen(f"http://{host}:9090/counts", timeout=1) as response:
        return Counter(json.load(response))


def request(sock, user, cid, method, tag=""):
    uri = f"sip:{user}@{DOMAIN}"
    packet = (f"{method} {uri} SIP/2.0\r\n"
              f"Via: SIP/2.0/UDP {CALLER}:5061;branch=z9hG4bK-{cid[:18]};rport\r\n"
              f"From: <sip:alice@{DOMAIN}>;tag={cid[:12]}\r\nTo: <{uri}>{tag}\r\n"
              f"Call-ID: {cid}\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\n"
              f"Contact: <sip:alice@{CALLER}:5061>\r\nX-Secret: {SENTINEL.decode()}\r\n"
              "Content-Length: 0\r\n\r\n")
    sock.sendto(packet.encode(), ROUTER)


def reject(user, expected, cancel=False):
    cid = uuid4().hex + "@lab.invalid"
    before = counts()
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((CALLER, 5061))
        sock.settimeout(2)
        request(sock, user, cid, "INVITE")
        pending = {("INVITE", expected)}
        if cancel:
            wait_for(lambda: counts()["slow"] > before["slow"], .4)
            request(sock, user, cid, "INVITE")
            request(sock, user, cid, "CANCEL")
            pending.add(("CANCEL", 200))
        deadline = time.monotonic() + 3
        while pending:
            assert time.monotonic() < deadline
            data, peer = sock.recvfrom(65535)
            assert peer == ROUTER and cid.encode() in data
            status = int(data.split()[1])
            if status < 200:
                continue
            method = re.search(rb"(?im)^cseq: *1 +(\w+)", data).group(1).decode()
            assert (method, status) in pending, (method, status)
            pending.remove((method, status))
            if method == "INVITE":
                tag = re.search(rb"(?im)^to:.*?(;tag=[^;\s]+)", data).group(1).decode()
                request(sock, user, cid, "ACK", tag)
        time.sleep(2.1 if user in (102, 106) else .1)
    assert not upstream(cid)
    after = counts()
    assert after["requests"] - before["requests"] == 1
    assert after["effects"] == before["effects"]
    print(f"PASS {user} response {expected}, one request, no branch or write")
    return cid


def parallel_deadline():
    """One UDP source socket, two independent native transactions."""
    slow, fast = (uuid4().hex + "@lab.invalid" for _ in range(2))
    before = counts()
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((CALLER, 5061))
        sock.settimeout(2)
        start = time.monotonic()
        request(sock, 102, slow, "INVITE")
        wait_for(lambda: counts()["slow"] > before["slow"], .4)
        request(sock, 101, fast, "INVITE")
        elapsed = {}
        while len(elapsed) < 2:
            data, peer = sock.recvfrom(65535)
            assert peer == ROUTER and time.monotonic() - start < 1.5
            status = int(data.split()[1])
            if status < 200:
                continue
            cid = re.search(rb"(?im)^call-id: *([^\r\n]+)", data).group(1).decode()
            assert cid not in elapsed and status == {fast: 403, slow: 500}[cid], status
            elapsed[cid] = time.monotonic() - start
            tag = re.search(rb"(?im)^to:.*?(;tag=[^;\s]+)", data).group(1).decode()
            request(sock, 101 if cid == fast else 102, cid, "ACK", tag)
        assert elapsed[fast] < elapsed[slow] and .35 <= elapsed[slow] < 1, elapsed.values()
    time.sleep(2)
    assert not upstream(slow) and not upstream(fast)
    assert counts()["requests"] == before["requests"] + 2
    print("PASS concurrent deny and timeout (ms)", round(1000*elapsed[fast]), round(1000*elapsed[slow]))


def managed():
    times = {100: [], 105: []}
    opened = Counter()
    for i in range(21):
        for user in ((100, 105) if i % 2 == 0 else (105, 100)):
            before = counts()
            call(user, timings=times[user])
            after = counts()
            assert after["requests"] == before["requests"] + 1
            opened[user] += after["connections"] - before["connections"]
    for user, values in times.items():
        warm = sorted(values[1:])
        print(user, "cold ms", values[0], "warm p50/p95/p99 ms",
              *(warm[math.ceil(len(warm)*p/100)-1] for p in (50, 95, 99)),
              "actual connections", opened[user])
    assert 0 < opened[105] < len(times[105]), "no managed HTTP reuse"
    before = counts()
    call(103)
    call(103)
    expected = 2
    if os.environ.get("CONTINUATION") == "1":
        call(104)
        expected += 1
        reject(106, 487, cancel=True)
        reject(106, 503)
        expected += 2
    assert counts()["requests"] == before["requests"] + expected
    assert counts("172.29.77.13")["requests"] == 0


def main():
    if os.environ.get("PRESSURE") == "1":
        from pressure import run
        run()
        return
    if OUTAGE:
        before = counts()
        call(100)
        reject(101, 403)
        reject(102, 487, cancel=True)
        call(100)
        assert counts()["requests"] == before["requests"] + 4
        return
    with socket.socket(type=socket.SOCK_DGRAM) as hep, HTTPServer((CALLER, 4318), TraceSink) as otlp:
        hep.bind((CALLER, 9060))
        threading.Thread(target=receive, args=(hep,), daemon=True).start()
        threading.Thread(target=otlp.serve_forever, daemon=True).start()
        if CONTROL:
            call(100)
        elif LIVE:
            call(100)
            call(103)
            call(103)
            if os.environ.get("CONTINUATION") == "1":
                call(104)
        elif os.environ.get("MANAGED") == "1":
            managed()
        else:
            before = counts()
            first = call(100)
            assert counts()["requests"] == before["requests"] + 1
            denied = reject(101, 403)
            cancelled = reject(102, 487, cancel=True)
            parallel_deadline()
            call(100)
            assert not upstream(cancelled) and not upstream(denied)
            assert upstream(first)["INVITE"] == 1
            assert counts("172.29.77.13")["requests"] == 0
        wait_for(lambda: spans.count("sip.egress") + spans.count("sip.ingress") >= len(observations))
        otlp.shutdown()
        assert not errors, errors
        if LIVE:
            from live import verify
            verify(frames, batches, observations, os.environ.get("CONTINUATION") == "1")
        print("PASS", "control" if CONTROL else "external guest",
              len(observations), "HEP observations,", len(spans), "OTLP spans", Counter(spans))


if __name__ == "__main__":
    main()
