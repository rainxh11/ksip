"""Bounded synthetic UDP SIP capture in the Asterisk network namespace."""
import socket
import struct
import time
from pathlib import Path

out = Path('/artifacts')
out.mkdir(parents=True, exist_ok=True)
ready = out / 'capture.ready'
ready.unlink(missing_ok=True)
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
    sock.bind(('eth0', 0))
    sock.settimeout(1)
    with (out / 'asterisk.pcap').open('wb', buffering=0) as capture:
        capture.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        ready.write_text('UDP SIP capture active\n', encoding='ascii')
        deadline = time.monotonic() + 180
        size = 24
        while time.monotonic() < deadline:
            try:
                packet = sock.recv(65535)
            except TimeoutError:
                continue
            if len(packet) < 42 or packet[12:14] != b'\x08\x00' or packet[23] != 17:
                continue
            udp = 14 + (packet[14] & 15) * 4
            if len(packet) < udp + 8:
                continue
            ports = struct.unpack_from('!HH', packet, udp)
            if 5060 not in ports:
                continue
            now = time.time_ns()
            record = struct.pack('<IIII', now // 1_000_000_000,
                                 now % 1_000_000_000 // 1000, len(packet), len(packet))
            size += len(record) + len(packet)
            if size > 8 * 1024 * 1024:
                raise RuntimeError('synthetic SIP capture exceeded 8 MiB')
            capture.write(record + packet)
ready.unlink(missing_ok=True)
