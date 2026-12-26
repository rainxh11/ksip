#!/usr/bin/env python3
"""Synthetic proxy continuation under an exhausted new-traffic bucket."""
import os
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time

server_addr = ("127.0.0.1", 15060)
client_addr = ("127.0.0.2", 15061)
upstream_addr = ("127.0.0.3", 15070)
config = f'''[server]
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
'''
def request(method, uri="sip:100@sip.lab.invalid", to="<sip:100@sip.lab.invalid>"):
    return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.2:15061;branch=z9hG4bK-overload\r\n"
            f"From: <sip:caller@sip.lab.invalid>;tag=caller\r\nTo: {to}\r\nCall-ID: overload\r\n"
            f"CSeq: 1 {method}\r\nContact: <sip:caller@127.0.0.2:15061>\r\n"
            "Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n").encode()
def recv_until(sock, prefix, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sock.settimeout(end - time.monotonic())
        packet = sock.recv(65535)
        if packet.startswith(prefix): return packet
    raise AssertionError(f"missing {prefix!r}")
def response(packet, code, reason):
    lines = packet.decode().split("\r\n")
    headers = [line for line in lines[1:] if line.lower().startswith(("via:", "from:", "to:", "call-id:", "cseq:"))]
    headers = [line + ";tag=callee" if line.lower().startswith("to:") and ";tag=" not in line else line for line in headers]
    return (f"SIP/2.0 {code} {reason}\r\n" + "\r\n".join(headers) + "\r\nContent-Length: 0\r\n\r\n").encode()

with tempfile.TemporaryDirectory() as tmp:
    shutil.copyfile(sys.argv[2], os.path.join(tmp, "router.wasm"))
    path = os.path.join(tmp, "server.toml")
    with open(path, "w", encoding="utf8") as f: f.write(config)
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); client.bind(client_addr)
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); upstream.bind(upstream_addr)
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); other.bind(("127.0.0.4", 0))
    server = subprocess.Popen([sys.argv[1], "--config", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"})
    try:
        time.sleep(1)
        assert server.poll() is None, "server startup failed"
        client.sendto(request("INVITE"), server_addr)
        forwarded = recv_until(upstream, b"INVITE ")
        recv_until(client, b"SIP/2.0 100 ")
        for _ in range(500): client.sendto(request("OPTIONS", "sip:health@localhost"), server_addr)
        time.sleep(.15)
        other.sendto(request("OPTIONS", "sip:health@localhost"), server_addr)
        recv_until(other, b"SIP/2.0 200 ")
        upstream.sendto(response(forwarded, 180, "Ringing"), server_addr)
        recv_until(client, b"SIP/2.0 180 ")
        client.sendto(request("CANCEL"), server_addr)
        recv_until(client, b"SIP/2.0 200 ")
        recv_until(upstream, b"CANCEL ")
        upstream.sendto(response(forwarded, 487, "Request Terminated"), server_addr)
        recv_until(client, b"SIP/2.0 487 ")
        client.sendto(request("ACK", to="<sip:100@sip.lab.invalid>;tag=callee"), server_addr)
        client.settimeout(.8)
        try:
            while True:
                assert not client.recv(65535).startswith(b"SIP/2.0 487 "), "ACK failed to stop retransmission"
        except TimeoutError:
            pass
        print("proxy overload: isolated source, 180, CANCEL, 487 and ACK timer suppression verified")
    finally:
        server.send_signal(signal.SIGTERM)
        output = server.communicate(timeout=10)[0].decode(errors="replace")
        print(output)
        client.close(); upstream.close(); other.close()
    assert "UDP admission limited" in output
    assert server.returncode == 0
