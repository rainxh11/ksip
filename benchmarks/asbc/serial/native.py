"""Run the shared two-peer test against a restricted UDP proxy."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from check import A, B, C, K, branch, check_forward, field, quiet, receive, request, run_cases


def ready(server):
    proxy = ("127.0.0.10", 5060)
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.20", 5061))
        client.settimeout(.25)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            assert server.poll() is None, "proxy exited before readiness"
            client.sendto(
                b"OPTIONS sip:health@sip.lab.invalid SIP/2.0\r\n"
                b"Via: SIP/2.0/UDP 127.0.0.20:5061;branch=z9hG4bK-ready;rport\r\n"
                b"From: <sip:probe@sip.lab.invalid>;tag=probe\r\n"
                b"To: <sip:health@sip.lab.invalid>\r\nCall-ID: readiness@lab.invalid\r\n"
                b"CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
                proxy,
            )
            try:
                packet, peer = client.recvfrom(4096)
            except TimeoutError:
                continue
            assert peer == proxy and packet.startswith(b"SIP/2.0 200 ")
            return
    raise AssertionError("proxy readiness timeout")


def silence():
    # Keep the alternate socket bound for the full transaction lifetime.
    with (socket.socket(type=socket.SOCK_DGRAM) as client,
          socket.socket(type=socket.SOCK_DGRAM) as primary,
          socket.socket(type=socket.SOCK_DGRAM) as backup):
        for sock, address in ((client, C), (primary, A), (backup, B)):
            sock.bind(address)
        case = "serial-local-timeout"
        invite = request("INVITE", case)
        start = time.monotonic()
        client.sendto(invite, K)
        first = receive(primary, "INVITE ", case)
        check_forward(first, case)
        assert receive(primary, "INVITE ", case) == first
        final = receive(client, "SIP/2.0 408 ", case, timeout=36)
        assert 31 <= time.monotonic() - start < 37
        client.sendto(request("ACK", case, to=field(final, "To"), via=branch(invite.decode())), K)
        quiet(backup)
        print("PASS native serial-local-timeout", flush=True)


def main():
    if not __debug__ or not Path("/.dockerenv").is_file() or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise RuntimeError("requires isolated Linux Docker and enabled assertions")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        shutil.copyfile("/policy.wasm", root / "router.wasm")
        config = root / "server.toml"
        config.write_text("""[server]
listen = "127.0.0.10:5060"
workers = 2
queue_capacity = 16
[routing]
component = "router.wasm"
profile = "csharp-proxy"
allow_edits = false
[application]
domain = "sip.lab.invalid"
[proxy]
advertised = "127.0.0.10:5060"
trusted_ingress = "127.0.0.20:5061"
trusted_health_options = true
upstream = "127.0.0.11:5060"
target_domain = "pbx.lab.invalid"
[proxy.group]
alternate = "127.0.0.12:5060"
serial_domain = "asterisk-a.invalid"
parallel_domain = "parallel.lab.invalid"
serial_failure_retry = true
""")
        with subprocess.Popen(["/usr/local/bin/ksip", "--config", str(config)]) as server:
            try:
                ready(server)
                run_cases(native=True)
                silence()
                assert server.poll() is None
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)


if __name__ == "__main__":
    main()
