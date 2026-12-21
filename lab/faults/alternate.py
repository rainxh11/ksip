"""Record any packet received at the unconfigured alternate synthetic target."""
import socket
from pathlib import Path

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('172.29.84.12', 5060))
    with Path('/artifacts/alternate.log').open('w', buffering=1) as out:
        while True:
            data, peer = sock.recvfrom(65535)
            out.write(f'{peer[0]}:{peer[1]} {data[:100]!r}\n')
