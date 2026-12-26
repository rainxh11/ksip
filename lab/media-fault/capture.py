"""Bounded Ethernet PCAP writer in one isolated service network namespace."""
import socket
import struct
import sys
import time
from pathlib import Path

name = sys.argv[1]
assert name in ('relay', 'forwarder', 'peer')
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as raw:
    raw.bind(('eth0', 0))
    raw.settimeout(.2)
    with (Path('/artifacts') / f'{name}.pcap').open('wb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        out.flush()
        deadline = time.monotonic() + 180
        count = 0
        while time.monotonic() < deadline:
            try:
                frame = raw.recv(65535)
            except TimeoutError:
                continue
            stamp = time.time_ns()
            seconds, nanos = divmod(stamp, 1_000_000_000)
            out.write(struct.pack('<IIII', seconds, nanos // 1000, len(frame), len(frame)))
            out.write(frame)
            out.flush()
            count += 1
            if count >= 50000:
                raise RuntimeError('capture packet bound exceeded')
        raise RuntimeError('capture lifetime bound exceeded')
