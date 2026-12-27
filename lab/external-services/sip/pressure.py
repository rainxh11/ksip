"""Interleaved SIP transactions with an independent HTTP barrier and sink counts."""
from collections import Counter
import math
import os
import re
import socket
import time
from uuid import uuid4

from check_call import CALLER, ROUTER, counts, request, wait_for


def identifier():
    return uuid4().hex + "@lab.invalid"


def response(sock):
    packet, sender = sock.recvfrom(65535)
    assert sender == ROUTER
    code = int(packet.split()[1])
    key = re.search(rb"(?im)^call-id: *([^\r\n]+)", packet).group(1).decode()
    if code < 200:
        return key, code, ""
    tag = re.search(rb"(?im)^to:.*?(;tag=[^;\s]+)", packet).group(1).decode()
    return key, code, tag


def batch(sock, users, overload=False):
    pending, rtt = {}, {101: [], 102: []}
    for user in users:
        key = identifier()
        pending[key] = user, time.monotonic()
        request(sock, user, key, "INVITE")
    peak = len(pending)
    deadline = time.monotonic() + 2
    codes = Counter()
    while pending:
        assert time.monotonic() < deadline
        key, status, tag = response(sock)
        if status < 200:
            continue
        user, start = pending.pop(key)
        rtt[user].append((time.monotonic()-start)*1000)
        codes[status] += 1
        if overload:
            assert status in (500, 503), status
        else:
            assert status == {101: 403, 102: 500}[user], status
        request(sock, user, key, "ACK", tag)
    assert sum(codes.values()) == peak
    return rtt, codes


def percentile(values, p):
    return round(sorted(values)[math.ceil(p * len(values))-1], 2)


def run():
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((CALLER, 5061))
        sock.settimeout(2)
        before = counts()
        _, statuses = batch(sock, [102] * 12, overload=True)
        admitted = counts()["slow"] - before["slow"]
        assert 0 < admitted <= 8, admitted
        print("PASS burst of 12, <=8 admitted", admitted, dict(statuses))
        delay, fast = [], []
        start = time.monotonic()
        rounds = 1350 if os.environ.get("SOAK") == "1" else 120
        for i in range(rounds):
            sample, _ = batch(sock, [102, 101, 102, 101])
            delay.extend(sample[102])
            fast.extend(sample[101])
            if (i + 1) % 150 == 0:
                print("Completed", (i + 1) * 4, "INVITEs")
        duration = time.monotonic() - start
        after = counts()
        assert after["requests"] - before["requests"] == 4 * rounds + admitted
        assert after["effects"] == before["effects"]
        assert percentile(fast, .95) < percentile(delay, .50)
        print("PASS", 4 * rounds, "mixed INVITEs", round(duration, 3), "seconds",
              round(4 * rounds/duration, 2), "transactions/s")
        for name, values in (("deny", fast), ("deadline", delay)):
            print(name, "p50/p95/p99 ms", *(percentile(values, p) for p in (.5, .95, .99)))
        print("deadline p99 deviation from 450ms", round(percentile(delay, .99)-450, 2))
        assert counts("172.29.77.13")["requests"] == 0
        with socket.create_connection((ROUTER[0], 15200), timeout=2) as control:
            before = counts()
            request(sock, 102, identifier(), "INVITE")
            wait_for(lambda: counts()["slow"] > before["slow"], .4)
            started = time.monotonic()
            control.sendall(b"!")
            with control.makefile("rb") as stream:
                pct, peak = stream.readline(64).decode().split()
                assert not stream.read(1)
            print("Mean router cgroup CPU %", pct, "process high-water RSS KiB", peak)
            print("Shutdown observed after", round((time.monotonic()-started)*1000), "ms")
            assert counts()["requests"] == before["requests"] + 1


if __name__ == "__main__":
    run()
