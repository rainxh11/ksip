#!/usr/bin/env python3
"""Isolated synthetic standalone edited-relay process check; no external I/O."""
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

if len(sys.argv) != 3:
    raise SystemExit("usage: edited_relay_wire.py KSIP_BINARY COMPONENT")


def recv(sock, prefix, timeout=5):
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f"missing {prefix!r}")
        sock.settimeout(remaining)
        packet, _ = sock.recvfrom(65535)
        if packet.startswith(prefix):
            return packet


def request(method, branch="edited", to_tag=""):
    return (
        f"{method} sip:100@source.invalid SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP 127.0.0.2:25061;branch=z9hG4bK-{branch}\r\n"
        f"From: <sip:caller@source.invalid>;tag=caller\r\n"
        f"To: <sip:100@source.invalid>{to_tag}\r\n"
        "Call-ID: edited-wire\r\n"
        f"CSeq: 1 {method}\r\n"
        "Contact: <sip:caller@127.0.0.2:25061>\r\n"
        "Max-Forwards: 70\r\nX-Remove: original\r\nX-Keep: original\r\n"
        "Content-Length: 0\r\n\r\n"
    ).encode()


def response(packet, code, reason):
    lines = packet.decode("ascii").split("\r\n")
    headers = [line for line in lines[1:] if line.lower().startswith(("via:", "from:", "to:", "call-id:", "cseq:"))]
    headers = [line + ";tag=callee" if line.lower().startswith("to:") and ";tag=" not in line else line for line in headers]
    return (f"SIP/2.0 {code} {reason}\r\n" + "\r\n".join(headers) + "\r\nContent-Length: 0\r\n\r\n").encode()


def run_profile(binary, component, allow):
    server_addr = ("127.0.0.1", 25060)
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(("127.0.0.2", 25061))
    upstream.bind(("127.0.0.3", 25070))
    other.bind(("127.0.0.4", 0))
    with tempfile.TemporaryDirectory(prefix="ksip-edit-wire-") as tmp:
        root = pathlib.Path(tmp)
        shutil.copyfile(component, root / "router.wasm")
        config = f'''[server]
listen = "127.0.0.1:25060"
workers = 1
queue_capacity = 8
[routing]
component = "router.wasm"
allow_edits = {str(allow).lower()}
[application]
domain = "source.invalid"
[proxy]
advertised = "127.0.0.1:25060"
trusted_ingress = "127.0.0.2:25061"
upstream = "127.0.0.3:25070"
target_domain = "target.invalid"
'''
        (root / "server.toml").write_text(config, encoding="utf-8")
        with (root / "server.log").open("wb") as log:
            proc = subprocess.Popen([binary, "--config", str(root / "server.toml")], stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "NO_COLOR": "1"})
            try:
                health = (b"OPTIONS sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.4:25064;branch=z9hG4bK-health\r\nFrom: <sip:a@localhost>;tag=1\r\nTo: <sip:health@localhost>\r\nCall-ID: health\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
                deadline = time.monotonic() + 10
                while True:
                    if proc.poll() is not None:
                        raise AssertionError("server exited during startup")
                    other.sendto(health, server_addr)
                    try:
                        recv(other, b"SIP/2.0 200 ", 0.2)
                        break
                    except (TimeoutError, socket.timeout):
                        if time.monotonic() >= deadline:
                            raise AssertionError("server readiness timed out")
                other.sendto(request("INVITE", "untrusted"), server_addr)
                upstream.settimeout(0.25)
                try:
                    upstream.recvfrom(65535)
                    raise AssertionError("untrusted source relayed")
                except socket.timeout:
                    pass
                client.sendto(request("INVITE"), server_addr)
                recv(client, b"SIP/2.0 100 ")
                if not allow:
                    recv(client, b"SIP/2.0 500 ")
                    upstream.settimeout(0.5)
                    try:
                        upstream.recvfrom(65535)
                        raise AssertionError("disabled edits relayed")
                    except socket.timeout:
                        pass
                    return
                forwarded = recv(upstream, b"INVITE ")
                assert forwarded.startswith(b"INVITE sip:100@target.invalid SIP/2.0\r\n")
                assert b"branch=z9hG4bK-edited" in forwarded, "unexpected untrusted transaction relayed"
                assert b"X-Policy-Trace: staged\r\n" in forwarded
                assert b"X-Keep: original\r\n" in forwarded
                assert b"X-Remove:" not in forwarded
                assert b"From: <sip:caller@source.invalid>;tag=caller\r\n" in forwarded
                client.sendto(request("INVITE"), server_addr)
                recv(client, b"SIP/2.0 100 ")
                original_via = next(line for line in forwarded.split(b"\r\n") if line.lower().startswith(b"via:"))
                deadline = time.monotonic() + 0.25
                while time.monotonic() < deadline:
                    upstream.settimeout(deadline - time.monotonic())
                    try:
                        duplicate, _ = upstream.recvfrom(65535)
                    except socket.timeout:
                        break
                    if duplicate.startswith(b"INVITE "):
                        via = next(line for line in duplicate.split(b"\r\n") if line.lower().startswith(b"via:"))
                        assert via == original_via, "duplicate created a new branch"
                upstream.sendto(response(forwarded, 180, "Ringing"), server_addr)
                recv(client, b"SIP/2.0 180 ")
                client.sendto(request("CANCEL"), server_addr)
                recv(client, b"SIP/2.0 200 ")
                recv(upstream, b"CANCEL ")
                upstream.sendto(response(forwarded, 487, "Request Terminated"), server_addr)
                recv(client, b"SIP/2.0 487 ")
                recv(upstream, b"ACK ")
                client.sendto(request("ACK", to_tag=";tag=callee"), server_addr)
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
                if proc.returncode != 0:
                    raise AssertionError("server did not exit cleanly")
                client.close()
                upstream.close()
                other.close()


run_profile(sys.argv[1], sys.argv[2], True)
run_profile(sys.argv[1], sys.argv[2], False)
print("standalone edited relay: opt-in, allowed wire edits, admission, duplicate, CANCEL and ACK passed")
