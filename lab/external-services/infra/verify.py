"""Synthetic service controls. Run only on the isolated test-runner address."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPSConnection, RemoteDisconnected
import json
from pathlib import Path
import socket
import ssl
import time

secrets = Path("/run/ksip")
host = "billing.internal"
for label, last in (("billing", 10), ("postgres", 11), ("redis", 12), ("denied", 13)):
    assert socket.gethostbyname(label + ".internal") == f"172.29.77.{last}"
ca = ssl.create_default_context(cafile=str(secrets / "ca.pem"))


def request(path, method="GET", data=None, headers=None, target=host, port=8080):
    conn = (HTTPSConnection(target, port, timeout=4, context=ca) if port == 8443
            else HTTPConnection(target, port, timeout=4))
    try:
        conn.request(method, path, data, headers or {})
        response = conn.getresponse()
        return response.status, response.read(), response.getheader("Location")
    finally:
        conn.close()


def counters(server=host):
    status, body, _ = request("/counts", target=server, port=9090)
    assert status == 200
    return json.loads(body)


for server in (host, "denied.internal"):
    assert request("/reset", "POST", target=server, port=9090)[0] == 204
shared = HTTPConnection(host, 8080, timeout=2)
for _ in range(3):
    shared.request("GET", "/allow")
    reply = shared.getresponse()
    assert reply.version == 11 and reply.read() == b"allow"
shared.close()
assert counters()["connections"] == 1 and counters()["requests"] == 3
print("PASS three HTTP/1.1 requests over one connection")
assert request("/allow")[:2] == request("/allow", port=8443)[:2] == (200, b"allow")
try:
    request("/allow", target="172.29.77.10", port=8443)
except ssl.SSLCertVerificationError:
    pass
else:
    raise AssertionError("certificate accepted for an IP without a matching SAN")
assert request("/authenticated")[0] == 401
auth = "Bearer " + (secrets / "http-token").read_text()
assert request("/authenticated", headers={"Authorization": auth})[0] == 200
assert len(request("/large")[1]) > 65536
assert request("/redirect")[2] == "http://denied.internal:8080/target"
assert not counters("denied.internal").get("requests")
assert request("/v1/error")[0] == 503
assert json.loads(request("/v1/customers/blocked")[1])["verified"] is False
with ThreadPoolExecutor(1) as pool:
    future = pool.submit(request, "/slow")
    deadline = time.monotonic() + 1
    while not counters().get("slow"):
        assert time.monotonic() < deadline
        time.sleep(.02)
    assert not future.done()
    assert request("/release", "POST", port=9090)[0] == 204
    assert future.result(timeout=1)[0] == 200
print("PASS DNS, HTTPS, hostname rejection, auth, redirect, errors, cap and delay barrier")
key = {"Idempotency-Key": "reservation-test"}
try:
    request("/v1/reservations", "POST", b"one", {**key, "X-Lab-Commit-Drop": "1"})
except RemoteDisconnected:
    pass
else:
    raise AssertionError("expected an ambiguous response")
assert request("/v1/reservations/reservation-test")[0] == 200
assert request("/v1/reservations", "POST", b"one", key)[0] == 200
assert request("/v1/reservations", "POST", b"two", key)[0] == 409
assert counters()["effects"] == 1
with socket.create_connection((host, 9000), timeout=2) as echo:
    echo.sendall(b"fixture")
    echo.shutdown(socket.SHUT_WR)
    assert echo.makefile("rb").read() == b"fixture"
assert counters()["echo"] == 1
assert request("/reset", "POST", port=9090)[0] == 204
print("PASS TCP echo, commit before disconnect, reconciliation and deduplication")


def redis(*args, role="guest"):
    def command(*parts):
        def encode(s):
            return b"$%d\r\n" % len(s) + s + b"\r\n"
        conn.sendall(b"*%d\r\n" % len(parts) + b"".join(encode(s.encode()) for s in parts))
        line = stream.readline()
        if line.startswith(b"$") and int(line[1:]) >= 0:
            return stream.read(int(line[1:]) + 2)[:-2]
        return line.rstrip()

    with socket.create_connection(("redis.internal", 6379), timeout=2) as conn, conn.makefile("rb") as stream:
        if role:
            assert command("AUTH", "ksip_" + role, (secrets / ("redis-" + role)).read_text()) == b"+OK"
        return command(*args)


assert redis("PING", role=None).startswith(b"-NOAUTH")
assert redis("GET", "unrelated:key").startswith(b"-NOPERM")
assert redis("KEYS", "*").startswith(b"-NOPERM")
assert redis("SET", "ksip:test", "0", "EX", "20") == b"+OK"
with ThreadPoolExecutor(4) as pool:
    assert len(set(pool.map(lambda _: redis("INCR", "ksip:test"), range(12)))) == 12
assert redis("GET", "ksip:test", role="service") == b"12"
assert 0 < int(redis("TTL", "ksip:test")[1:]) <= 20
assert redis("DEL", "ksip:test") == b":1"
assert redis("SET", "ksip:expiry", "one", "EX", "1") == b"+OK"
time.sleep(1.1)
assert redis("GET", "ksip:expiry") == b"$-1"
print("PASS Redis role and key restrictions, concurrent increments, TTL and expiry")
