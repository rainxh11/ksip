"""Single-call address/port translation fixture. No privileged network setup."""
from contextlib import ExitStack
import json
from pathlib import Path
import re
import select
import socket
import struct
import time

CLIENT, GATEWAY = "172.29.94.21", "172.29.92.20"
INSIDE, OUTSIDE = "172.29.94.22", "172.29.92.22"
CONTROL, FRONT, BACK = 19555, 19556, 19557


def discover(listener):
    # Answer one browser's STUN Binding requests for the fixed UDP mapping.
    # The browser constructs the reflexive candidate in its own SDP.
    with socket.socket(type=socket.SOCK_DGRAM) as stun:
        stun.bind((INSIDE, 19558))
        deadline = time.monotonic() + 35
        observed = set()
        for _ in range(32):
            ready, _, _ = select.select([listener, stun], [], [], max(0, deadline - time.monotonic()))
            assert ready, "no ICE discovery before deadline"
            if listener in ready:
                return observed
            request, peer = stun.recvfrom(2048)
            assert peer[0] == CLIENT and peer[1] >= 1024
            assert len(request) >= 20 and request[:2] == b"\x00\x01" and request[4:8] == b"\x21\x12\xa4\x42"
            observed.add(peer[1])
            mapped = struct.pack("!HHHHI", 0x0020, 8, 1, BACK ^ 0x2112,
                                 int.from_bytes(socket.inet_aton(OUTSIDE), "big") ^ 0x2112a442)
            stun.sendto(struct.pack("!HH", 0x101, len(mapped)) + request[4:20] + mapped, peer)
        raise AssertionError("STUN request limit")


def frame(conn, name):
    data = bytearray()
    until = time.monotonic() + 16
    while len(data) < 16384 and time.monotonic() < until:
        part = conn.recv(16384 - len(data))
        assert part, "control channel closed"
        data.extend(part)
        if data.endswith(b"\n"):
            obj = json.loads(data)
            assert type(obj) is dict and list(obj) == [name]
            return obj[name]
    raise AssertionError("control frame exceeded limit")


def send(conn, name, value):
    conn.sendall(json.dumps({name: value}).encode() + b"\n")


def candidate(sdp, address, low, high, kind="host"):
    matches = []
    for line in sdp.splitlines():
        if not line.startswith("a=candidate:"):
            continue
        parts = line.split()
        if len(parts) >= 8 and parts[1] == "1" and parts[2].lower() == "udp" and parts[7] == kind:
            assert parts[4] == address and parts[6] == "typ"
            assert low <= int(parts[5]) <= high
            matches.append(parts)
    assert len(matches) == 1, "one pinned UDP candidate required"
    return matches[0]


def inside_answer(answer, selected):
    # Expose the PBX through a fixed inside port. Leave the offer unchanged.
    lines = []
    for line in answer.split("\r\n"):
        if line.startswith("a=candidate:"):
            if line.split() != selected:
                continue
            fields = selected.copy()
            fields[4:6] = [INSIDE, str(FRONT)]
            line = " ".join(fields)
        elif line.startswith("m=audio "):
            line = re.sub(r"^m=audio \d+ ", f"m=audio {FRONT} ", line)
        elif line == f"c=IN IP4 {GATEWAY}":
            line = f"c=IN IP4 {INSIDE}"
        lines.append(line)
    return "\r\n".join(lines)


def run():
    assert __debug__ and Path("/.dockerenv").is_file()
    assert all(row.split()[1] != "00000000" for row in Path("/proc/net/route").read_text().splitlines()[1:])
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind((INSIDE, CONTROL))
        listener.listen(1)
        listener.settimeout(35)
        observed = discover(listener)
        conn, peer = listener.accept()
        browser = stack.enter_context(conn)
        assert peer[0] == CLIENT
        browser.settimeout(12)
        driver = stack.enter_context(socket.create_connection((GATEWAY, CONTROL), timeout=12))
        offer = frame(browser, "offer")
        client = candidate(offer, CLIENT, 1024, 65535)
        assert int(client[5]) in observed and int(client[5]) != BACK
        candidate(offer, OUTSIDE, BACK, BACK, "srflx")
        print("PASS Chromium announced mapped candidate after local STUN discovery")
        send(driver, "offer", offer)
        answer = frame(driver, "answer")
        gateway = candidate(answer, GATEWAY, 10000, 10100)
        front = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        back = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        front.bind((INSIDE, FRONT))
        back.bind((OUTSIDE, BACK))
        front.connect((CLIENT, int(client[5])))
        back.connect((GATEWAY, int(gateway[5])))
        send(browser, "answer", inside_answer(answer, gateway))
        counts = {front: [0, 0, 0], back: [0, 0, 0]}
        deadline = time.monotonic() + 32
        for _ in range(8000):
            assert time.monotonic() < deadline, "mapping timed out"
            readable, _, _ = select.select([front, back, browser], [], [], 1)
            if browser in readable:
                print("Mapping packet counts", counts[front], counts[back])
                assert frame(browser, "success") is True
                for stun, dtls, media in counts.values():
                    assert stun and dtls and media >= 15, "missing ICE, DTLS or media on translation path"
                print("PASS translated ICE and DTLS in both directions, media packets",
                      counts[front][2], counts[back][2])
                send(driver, "success", True)
                assert frame(driver, "done") is True
                send(browser, "done", True)
                return
            for source in readable:
                packet = source.recv(4097)
                assert 0 < len(packet) <= 4096
                if packet[0] < 4 and packet[4:8] == b"\x21\x12\xa4\x42":
                    kind = 0
                elif 20 <= packet[0] <= 63:
                    kind = 1
                elif 128 <= packet[0] <= 191:
                    kind = 2
                else:
                    raise AssertionError("unexpected packet class")
                counts[source][kind] += 1
                (back if source is front else front).send(packet)
        raise AssertionError("mapping packet limit")


if __name__ == "__main__":
    run()
