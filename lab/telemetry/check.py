"""Independent HEP decoder and real-process failure checks. Run in the dev image."""
import contextlib
import ipaddress
import os
import re
from pathlib import Path
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

HOST = "127.0.0.1"
SIP = (HOST, 15060)
BINARY = sys.argv[1] if len(sys.argv) > 1 else "/cache/forge-target/debug/ksip"
SENTINEL = b"DO_NOT_EXPORT_THIS"
REQUEST = (
    b"OPTIONS sip:health@localhost SIP/2.0\r\n"
    b"Via: SIP/2.0/UDP localhost;branch=z9hG4bKtest\r\n"
    b"From: <sip:a@localhost>;tag=tag\r\nTo: <sip:health@localhost>\r\n"
    b"Call-ID: probe-777@test\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 10\r\n"
    b"Proxy-Authorization: " + SENTINEL + b"\r\nX-Secret: " + SENTINEL +
    b"\r\nContent-Length: 0\r\n\r\n"
)


def decode(data, expected_call=b"probe-777@test"):
    assert data[:4] == b"HEP3" and len(data) == int.from_bytes(data[4:6], "big")
    assert SENTINEL not in data
    pos, fields = 6, {}
    while pos < len(data):
        vendor, kind, length = struct.unpack_from("!HHH", data, pos)
        assert vendor == 0 and kind not in fields and 6 < length <= len(data) - pos
        fields[kind] = data[pos+6:pos+length]
        pos += length
    assert pos == len(data)
    assert set(fields) == {1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 15}
    assert fields[1] == b"\x02" and fields[11] == b"\x01"
    assert int.from_bytes(fields[12], "big") == 1001
    assert abs(time.time() - int.from_bytes(fields[9], "big")) < (20 if expected_call else 180)
    assert int.from_bytes(fields[10], "big") < 1_000_000
    assert fields[15].endswith(b"Content-Length: 0\r\n\r\n")
    if expected_call:
        assert b"Call-ID: " + expected_call + b"\r\n" in fields[15]
    return fields


def pair(records, client):
    for i, frame in enumerate(records):
        f = decode(frame)
        assert f[2] == b"\x11"
        src, dst = [(str(ipaddress.ip_address(f[k])), int.from_bytes(f[k+4], "big")) for k in (3, 4)]
        assert (src, dst) == ((SIP, client) if i % 2 else (client, SIP))
        assert f[15].startswith(b"SIP/2.0 200" if i % 2 else b"OPTIONS ")


def receive(stream, count):
    """Exercise segmentation at magic, length and chunk boundaries."""
    data, result = b"", []
    stream.settimeout(2)
    for size in [1, 2, 1, 3, 5] + [8192] * 100:
        part = stream.recv(size)
        assert part
        data += part
        while len(data) >= 6:
            length = int.from_bytes(data[4:6], "big")
            assert length >= 6
            if len(data) < length:
                break
            result.append(data[:length])
            data = data[length:]
        if len(result) >= count:
            assert not data and len(result) == count
            return result
    raise AssertionError("missing HEP messages")


def metrics():
    with urllib.request.urlopen("http://127.0.0.1:19400/metrics", timeout=1) as req:
        return {k.removeprefix("ksip_hep_"): int(v) for k, v in
                (line.split() for line in req.read().decode().splitlines())}


def wait_for(key, value):
    for _ in range(150):
        m = metrics()
        if m[key] >= value:
            return m
        time.sleep(.02)
    raise AssertionError((key, value, m))


def config(port, transport="tcp", extra=""):
    return (f'[hep]\ntransport="{transport}"\ndestination="127.0.0.1:{port}"\n'
            'capture_id=1001\ntimeout_ms=100\n' + extra)


@contextlib.contextmanager
def server(directory, *, require_revocation=True):
    path = Path(directory) / "observer.toml"
    def write(settings):
        path.write_text('metrics="127.0.0.1:19400"\n' + settings)

    write("")
    with tempfile.TemporaryFile() as logs:
        proc = subprocess.Popen([BINARY, "--listen", f"{HOST}:15060"],
                                env=dict(os.environ, KSIP_OBSERVABILITY=str(path)),
                                stdout=logs, stderr=logs)
        def reload(settings, rejected=False):
            key = "rejected" if rejected else "reloads"
            next_count = metrics()[key] + 1
            write(settings)
            proc.send_signal(signal.SIGUSR2)
            wait_for(key, next_count)
        try:
            for _ in range(100):
                assert proc.poll() is None
                try:
                    metrics()
                    break
                except OSError:
                    time.sleep(.03)
            reload.pid = proc.pid
            yield reload
        finally:
            start = time.monotonic()
            proc.terminate()
            try:
                assert proc.wait(timeout=2) == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            assert time.monotonic() - start < 1.6
            logs.seek(0)
            data = logs.read()
            assert SENTINEL not in data
            stopped = re.search(rb"observation stopped admitted=(\d+) settled=(\d+) retained=(\d+) revoked=(\d+)", data)
            assert stopped, "shutdown accounting unavailable"
            admitted, settled, retained, revoked = map(int, stopped.groups())
            assert admitted == settled and retained == 0
            if require_revocation:
                assert revoked > 0


def probe(client):
    client.sendto(REQUEST, SIP)
    reply, peer = client.recvfrom(4096)
    assert peer == SIP and reply.startswith(b"SIP/2.0 200 ")
    return reply


def certificates(directory):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    for name in ("lab", "other"):
        pem, key = [str(Path(directory) / (name + ext)) for ext in (".pem", ".key")]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", pem, "-days", "1", "-subj", "/CN=collector",
                        "-addext", "subjectAltName=DNS:collector", "-addext", "basicConstraints=CA:false"],
                       check=True, stderr=subprocess.DEVNULL)
        if name == "lab":
            ctx.load_cert_chain(pem, key)
    return ctx


def main():
    with tempfile.TemporaryDirectory() as tmp, server(tmp) as reload, \
            socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
        client.bind((HOST, 0))
        client.settimeout(2)
        udp.bind((HOST, 0))
        udp.settimeout(1)
        tcp.bind((HOST, 0))
        tcp.settimeout(2)
        port = tcp.getsockname()[1]
        expected = probe(client)
        assert metrics()["attempted"] == 0
        reload(config(udp.getsockname()[1], "udp"))
        assert probe(client) == expected
        pair([udp.recv(4096), udp.recv(4096)], client.getsockname())
        reload("invalid = true", rejected=True)
        assert probe(client) == expected
        pair([udp.recv(4096), udp.recv(4096)], client.getsockname())
        reload(config(udp.getsockname()[1], "udp", "udp_max_datagram_bytes=256\n"))
        assert probe(client) == expected
        wait_for("oversize", 2)
        print("PASS disabled, UDP, redaction, invalid reload and cap")
        reload(config(port))
        assert probe(client) == expected
        wait_for("unavailable", 2)
        tcp.listen()
        time.sleep(.2)
        for _ in range(3):
            assert probe(client) == expected
        with tcp.accept()[0] as peer:
            pair(receive(peer, 6), client.getsockname())
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        time.sleep(.05)
        assert probe(client) == expected
        wait_for("uncertain", 1)
        time.sleep(.2)
        assert probe(client) == expected
        with tcp.accept()[0] as peer:
            pair(receive(peer, 2), client.getsockname())
        print("PASS TCP fragments, retransmissions, outage, reset and reconnect")
        tls = certificates(tmp)
        for ca, name in [("lab", "wrong"), ("other", "collector"), ("lab", "collector")]:
            reload(config(port, "tls", f'ca_file="{tmp}/{ca}.pem"\nserver_name="{name}"\n'))
            assert probe(client) == expected
            with tcp.accept()[0] as raw:
                raw.settimeout(1)
                try:
                    with tls.wrap_socket(raw, server_side=True) as secure:
                        assert (ca, name) == ("lab", "collector")
                        pair(receive(secure, 2), client.getsockname())
                except ssl.SSLError:
                    assert (ca, name) != ("lab", "collector")
        print("PASS TLS trust, wrong host and wrong CA")
        reload(config(port, "tls", f'ca_file="{tmp}/lab.pem"\nserver_name="collector"\n'
                      'queue_capacity=4\nqueue_max_bytes=4096\n'))
        for _ in range(100):
            assert probe(client) == expected
        assert metrics()["bytes"] <= 4096
        wait_for("quota", 1)
        # Revoke a populated worker while opening an unrelated UDP sink.
        # Tightened selection must hold even for repeated older Call-IDs.
        reload(config(udp.getsockname()[1], "udp", 'exclude_methods=["OPTIONS"]\n'))
        assert probe(client) == expected
        assert metrics()["filtered"] == 2
        udp.settimeout(.15)
        try:
            udp.recv(4096)
            raise AssertionError("revoked data arrived at a different destination")
        except socket.timeout:
            pass
        print("PASS endpoint replacement, old queue isolation and immediate exclusion")
        reload("")
        assert probe(client) == expected
        m = metrics()
        assert m["retained"] == m["bytes"] == 0
        assert m["capacity_bytes"] == 0 and m["dequeued"] == m["admitted"]
        assert m["hook_ns"] > 0 and m["export_ns"] > 0 and m["queue_delay_ns"] > 0
        assert m["wire_bytes"] > 0 and m["connections"] >= 3 and m["connect_errors"] >= 3
        assert m["attempted"] == sum(m[k] for k in
            ("admitted", "invalid", "quota", "busy", "oversize", "filtered")), m
        assert m["admitted"] == sum(m[k] for k in
            ("sent", "unavailable", "uncertain", "expired", "revoked")), m
        print("PASS stall, bounded admission, disable and conservation", m)
        # A fresh listener intentionally never answers the TLS ClientHello.
        reload(config(port, "tls", f'ca_file="{tmp}/lab.pem"\nserver_name="collector"\n'
                      'queue_capacity=32\n').replace("timeout_ms=100", "timeout_ms=600"))
        for _ in range(8):
            assert probe(client) == expected
        assert metrics()["retained"] >= 2
    print("PASS bounded shutdown and log sentinel")


if __name__ == "__main__":
    main()
