"""Synthetic parallel-fork challenge wire checks; run inside a network-none lab.

Usage: python3 -Bu scripts/fork_challenge_wire.py KSIP_BINARY COMPONENT
The component must route user 111 to the configured parallel group.
"""
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROXY = ("127.0.0.1", 15060)
PEERS = (("127.0.0.3", 15070), ("127.0.0.4", 15071))
CONFIG = """[server]
listen = "127.0.0.1:15060"
workers = 2
queue_capacity = 16
[routing]
component = "router.wasm"
allow_edits = false
[application]
domain = "sip.lab.invalid"
[proxy]
advertised = "127.0.0.1:15060"
trusted_ingress = "127.0.0.2:15061"
upstream = "127.0.0.3:15070"
target_domain = "asterisk-a.invalid"
[proxy.group]
alternate = "127.0.0.4:15071"
serial_domain = "serial.invalid"
parallel_domain = "parallel.invalid"
"""


def headers(packet, name):
    head = packet.partition(b"\r\n\r\n")[0]
    return [line.split(b":", 1)[1].strip() for line in head.split(b"\r\n")[1:]
            if b":" in line and line.split(b":", 1)[0].lower() == name.lower().encode()]


def one(packet, name):
    values = headers(packet, name)
    assert len(values) == 1, (name, values)
    return values[0]


def request(method, case, to=None):
    if to is None:
        to = b"<sip:111@sip.lab.invalid>"
    return (f"{method} sip:111@sip.lab.invalid SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP 127.0.0.2:15061;branch=z9hG4bK-{case}\r\n"
            "From: <sip:caller@sip.lab.invalid>;tag=caller\r\nTo: ").encode() + to + (
            f"\r\nCall-ID: {case}@lab.invalid\r\nCSeq: 1 {method}\r\n"
            "Contact: <sip:caller@127.0.0.2:15061>\r\n"
            "Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode()


def receive(sock, prefix, case, timeout=3):
    sock.settimeout(timeout)
    packet, peer = sock.recvfrom(65535)
    assert peer == PROXY and packet.startswith(prefix), (peer, packet[:300])
    assert one(packet, "call-id") == f"{case}@lab.invalid".encode(), packet[:300]
    return packet


def response(sock, invite, status, tag, extra=(), body=b""):
    lines = [f"SIP/2.0 {status}".encode()]
    for name in ("via", "from", "to", "call-id", "cseq"):
        values = headers(invite, name)
        assert values, (name, invite[:300])
        for value in values:
            if name == "to":
                value += b";tag=" + tag.encode()
            lines.append(name.encode() + b": " + value)
    lines.extend(extra)
    lines.extend([b"Content-Length: " + str(len(body)).encode(), b"", b""])
    wire = b"\r\n".join(lines) + body
    assert len(wire.split(b"\r\n\r\n", 1)[0]) + 4 <= 16384
    sock.sendto(wire, PROXY)


def branch_ack(sock, invite, case, tag):
    ack = receive(sock, b"ACK ", case)
    assert one(ack, "cseq") == b"1 ACK", ack[:300]
    assert headers(ack, "via") == headers(invite, "via")[:1], ack[:300]
    assert one(ack, "to").endswith(b";tag=" + tag.encode()), ack[:300]


def no_packets(sock, duration):
    sock.settimeout(duration)
    try:
        packet, peer = sock.recvfrom(65535)
    except socket.timeout:
        return
    raise AssertionError(f"unexpected packet from {peer}: {packet[:300]!r}")


def ready(client, server):
    health = request("OPTIONS", "health").replace(b"sip:111@sip.lab.invalid", b"sip:health@localhost")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        assert server.poll() is None, "server exited during startup"
        client.sendto(health, PROXY)
        try:
            receive(client, b"SIP/2.0 200 ", "health", timeout=.5)
            return
        except socket.timeout:
            pass
    raise AssertionError("no response to local OPTIONS")


def scenario(client, peers, case, responses, selected, expected, expected_tag, body=b""):
    invite = request("INVITE", case)
    client.sendto(invite, PROXY)
    forwarded = [receive(peer, b"INVITE ", case) for peer in peers]
    receive(client, b"SIP/2.0 100 ", case)
    for index, status, tag, extra, response_body in responses:
        response(peers[index], forwarded[index], status, tag, extra, response_body)
        branch_ack(peers[index], forwarded[index], case, tag)
    final = receive(client, f"SIP/2.0 {selected} ".encode(), case)
    assert one(final, "to").endswith(b";tag=" + expected_tag.encode()), final[:300]
    for name in ("www-authenticate", "proxy-authenticate"):
        assert headers(final, name) == expected.get(name, []), (name, headers(final, name))
    assert not headers(final, "x-unrelated"), final[:300]
    assert final.split(b"\r\n\r\n", 1)[1] == body
    assert int(one(final, "content-length")) == len(body)
    client.sendto(invite, PROXY)
    replay = receive(client, f"SIP/2.0 {selected} ".encode(), case)
    assert replay == final, "duplicate INVITE did not replay exact final"
    timed = receive(client, f"SIP/2.0 {selected} ".encode(), case, timeout=2)
    assert timed == final, "timer did not retransmit exact final"
    client.sendto(request("ACK", case, one(final, "to")), PROXY)
    no_packets(client, 1.3)
    print(f"PASS {case}: branches ACKed, final replayed and timer stopped", flush=True)


def run(client, peers):
    www = [b'Digest realm="alpha,one", nonce="n1"', b'Basic realm="second"']
    proxy = [b'Digest realm="beta,two", nonce="n2", qop="auth,auth-int"']
    for reverse in (False, True):
        entries = [(0, "401 Unauthorized", "www", [b"WWW-Authenticate: " + x for x in www], b"selected body"),
                   (1, "407 Proxy Authentication Required", "proxy", [b"Proxy-Authenticate: " + x for x in proxy] + [b"X-Unrelated: secret"], b"")]
        if reverse:
            entries.reverse()
        scenario(client, peers, "mixed-reverse" if reverse else "mixed-forward", entries,
                 401, {"www-authenticate": www, "proxy-authenticate": proxy}, "www", b"selected body")
    scenario(client, peers, "challenge-vs-404", [
        (0, "407 Proxy Authentication Required", "proxy", [b"Proxy-Authenticate: " + proxy[0]], b""),
        (1, "404 Not Found", "missing", [b"X-Unrelated: secret"], b"")],
        407, {"proxy-authenticate": proxy}, "proxy")
    scenario(client, peers, "redirect-priority", [
        (0, "401 Unauthorized", "www", [b"WWW-Authenticate: " + www[0]], b""),
        (1, "302 Moved Temporarily", "redirect", [b"Contact: <sip:other@lab.invalid>"], b"")],
        302, {}, "redirect")
    scenario(client, peers, "global-refusal", [
        (1, "407 Proxy Authentication Required", "proxy", [b"Proxy-Authenticate: " + proxy[0]], b""),
        (0, "603 Decline", "decline", [], b"")],
        603, {}, "decline")
    # Separate fields with identical values are still separate challenges.
    scenario(client, peers, "same-code", [
        (0, "407 Proxy Authentication Required", "same", [b"Proxy-Authenticate: " + proxy[0]], b""),
        (1, "407 Proxy Authentication Required", "other", [b"Proxy-Authenticate: " + proxy[0],
                                                            b"WWW-Authenticate: " + www[0]], b"")],
        407, {"proxy-authenticate": proxy * 2, "www-authenticate": www[:1]}, "same")
    large1 = b'Digest realm="' + b'a' * 9000 + b'", nonce="one"'
    large2 = b'Digest realm="' + b'b' * 9000 + b'", nonce="two"'
    # The proxy generates the 502 tag, so this case checks its ACK separately.
    case = "combined-overflow"
    invite = request("INVITE", case)
    client.sendto(invite, PROXY)
    forwarded = [receive(peer, b"INVITE ", case) for peer in peers]
    receive(client, b"SIP/2.0 100 ", case)
    for index, status, name, value in ((0, "401 Unauthorized", b"WWW-Authenticate", large1),
                                        (1, "407 Proxy Authentication Required", b"Proxy-Authenticate", large2)):
        tag = f"large{index}"
        response(peers[index], forwarded[index], status, tag, [name + b": " + value])
        branch_ack(peers[index], forwarded[index], case, tag)
    final = receive(client, b"SIP/2.0 502 ", case)
    assert not headers(final, "www-authenticate") and not headers(final, "proxy-authenticate")
    assert b";tag=" in one(final, "to") and int(one(final, "content-length")) == 0
    client.sendto(invite, PROXY)
    assert receive(client, b"SIP/2.0 502 ", case) == final
    assert receive(client, b"SIP/2.0 502 ", case, timeout=2) == final
    client.sendto(request("ACK", case, one(final, "to")), PROXY)
    no_packets(client, 1.3)
    print("PASS combined-overflow: local 502, no leaked challenges, caller ACK", flush=True)


def main():
    if not Path("/.dockerenv").is_file() or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise SystemExit("run inside Docker --network none")
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as primary, socket.socket(type=socket.SOCK_DGRAM) as alternate:
        client.bind(("127.0.0.2", 15061))
        for sock, address in zip((primary, alternate), PEERS):
            sock.bind(address)
        path = Path(tmp) / "server.toml"
        path.write_text(CONFIG)
        shutil.copyfile(sys.argv[2], path.with_name("router.wasm"))
        with subprocess.Popen([sys.argv[1], "--config", str(path)]) as server:
            try:
                ready(client, server)
                run(client, (primary, alternate))
            finally:
                server.terminate()
                server.wait(timeout=10)
            assert server.returncode == 0


if __name__ == "__main__":
    main()
