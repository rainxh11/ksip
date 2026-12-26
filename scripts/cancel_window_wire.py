"""Exercise the downstream CANCEL deadline with real UDP and the server clock."""
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


PROXY = ("127.0.0.1", 15060)
CONFIG = """[server]
listen = "127.0.0.1:15060"
workers = 2
queue_capacity = 8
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
"""


def request(method, to="<sip:100@sip.lab.invalid>"):
    return (
        f"{method} sip:100@sip.lab.invalid SIP/2.0\r\n"
        "Via: SIP/2.0/UDP 127.0.0.2:15061;branch=z9hG4bK-timer\r\n"
        "From: <sip:caller@sip.lab.invalid>;tag=caller\r\n"
        f"To: {to}\r\nCall-ID: cancel-window@lab.invalid\r\nCSeq: 1 {method}\r\n"
        "Contact: <sip:caller@127.0.0.2:15061>\r\n"
        "Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    ).encode()


def respond(upstream, packet, status):
    headers = [line for line in packet.split("\r\n")
               if line.lower().startswith(("via:", "from:", "to:", "call-id:", "cseq:"))]
    tagged = [line + ";tag=peer" if line.lower().startswith("to:") else line for line in headers]
    wire = [f"SIP/2.0 {status}", *tagged, "Content-Length: 0", "", ""]
    upstream.sendto("\r\n".join(wire).encode(), PROXY)


def expect(sock, prefix, method, timeout=3):
    sock.settimeout(timeout)
    packet, peer = sock.recvfrom(65535)
    text = packet.decode()
    assert peer == PROXY and text.startswith(prefix), text
    assert f"\r\ncseq: 1 {method}\r\n".lower() in text.lower(), text
    assert "\r\ncall-id: cancel-window@lab.invalid\r\n" in text.lower(), text
    return text


def check(client, upstream):
    client.sendto(request("INVITE"), PROXY)
    invite = expect(upstream, "INVITE ", "INVITE")
    expect(client, "SIP/2.0 100 ", "INVITE")
    client.sendto(request("CANCEL"), PROXY)
    expect(client, "SIP/2.0 200 ", "CANCEL")
    upstream.settimeout(0.15)
    try:
        raise AssertionError(f"early downstream send: {upstream.recv(65535)!r}")
    except TimeoutError:
        pass
    respond(upstream, invite, "180 Ringing")
    expect(client, "SIP/2.0 180 ", "INVITE")
    cancel = expect(upstream, "CANCEL ", "CANCEL")
    start = time.monotonic()
    respond(upstream, cancel, "200 OK")
    # A 200 to CANCEL is independent of INVITE. A late 183 must still
    # reach the caller, without renewing the cancellation deadline.
    for offset in (1, 16, 30):
        time.sleep(max(0, start + offset - time.monotonic()))
        respond(upstream, invite, "183 Session Progress")
        expect(client, "SIP/2.0 183 ", "INVITE")
    final = expect(client, "SIP/2.0 408 ", "INVITE", timeout=5)
    elapsed = time.monotonic() - start
    assert 31.8 <= elapsed <= 34, elapsed
    to = next(line.split(":", 1)[1].strip() for line in final.split("\r\n")
              if line.lower().startswith("to:"))
    client.sendto(request("ACK", to), PROXY)
    respond(upstream, invite, "487 Request Terminated")
    expect(upstream, "ACK ", "ACK")
    client.settimeout(1)
    try:
        raise AssertionError(f"unexpected second final: {client.recv(65535)!r}")
    except TimeoutError:
        pass
    print(f"PASS early CANCEL, 180, three 183s, 408 after {elapsed:.3f}s, ACK and late 487")


with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as client, \
        socket.socket(type=socket.SOCK_DGRAM) as upstream:
    client.bind(("127.0.0.2", 15061))
    upstream.bind(("127.0.0.3", 15070))
    path = Path(tmp) / "server.toml"
    path.write_text(CONFIG)
    shutil.copyfile(sys.argv[2], path.with_name("router.wasm"))
    with subprocess.Popen([sys.argv[1], "--config", str(path)]) as server:
        try:
            time.sleep(1)
            assert server.poll() is None, "server exited during startup"
            check(client, upstream)
        finally:
            server.terminate()
            server.wait(timeout=10)
        assert server.returncode == 0
