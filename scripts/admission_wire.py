#!/usr/bin/env python3
"""Synthetic local UDP overload and recovery against the real KSIP process."""
import os
import signal
import socket
import subprocess
import sys
import time

server = subprocess.Popen([sys.argv[1], "--listen", "127.0.0.1:15060"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env={**os.environ, "NO_COLOR": "1"})
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
sock.settimeout(0.2)
request = (b"OPTIONS sip:health@localhost SIP/2.0\r\n"
           b"Via: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-test\r\n"
           b"From: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\n"
           b"Call-ID: flood\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\n"
           b"Content-Length: 0\r\n\r\n")
try:
    time.sleep(0.5)
    if server.poll() is not None:
        raise RuntimeError("server exited before test")
    for _ in range(500):
        sock.sendto(request, ("127.0.0.1", 15060))
    count = 0
    while True:
        try:
            data, _ = sock.recvfrom(65535)
            assert data.startswith(b"SIP/2.0 200 ")
            count += 1
        except socket.timeout:
            break
    assert 0 < count < 500, count
    time.sleep(2.1)
    sock.sendto(request, ("127.0.0.1", 15060))
    assert sock.recvfrom(65535)[0].startswith(b"SIP/2.0 200 ")
    print(f"wire responses={count}/500; recovery=200")
finally:
    server.send_signal(signal.SIGTERM)
    output = server.communicate(timeout=10)[0].decode(errors="replace")
    print(output)
    sock.close()
assert "UDP admission limited" in output
assert "UDP admission counters" in output
assert server.returncode == 0
