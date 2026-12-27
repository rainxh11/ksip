"""Disposable lab only. Start with Compose exec in the non-root router service."""
import os
from pathlib import Path
import signal
import socket
import time

# Only the process sharing this test container is ever signalled.
assert Path("/proc/1/exe").resolve() == Path("/target/debug/ksip")
with socket.socket() as listener:
    listener.bind(("172.29.78.10", 15200))
    listener.settimeout(900 if os.environ.get("SOAK") == "1" else 150)
    listener.listen(1)
    start = time.monotonic()
    baseline = int(Path("/sys/fs/cgroup/cpu.stat").read_text().split()[1])
    conn, peer = listener.accept()
    with conn:
        conn.settimeout(2)
        assert peer[0] == "172.29.78.20" and conn.recv(1) == b"!"
        cpu = Path("/sys/fs/cgroup/cpu.stat").read_text().split()[1]
        peak = Path("/proc/1/status").read_text().split("VmHWM:")[1].split()[0]
        pct = (int(cpu) - baseline) / (10000 * (time.monotonic() - start))
        conn.sendall(f"{pct:.2f} {peak}\n".encode())
        os.kill(1, signal.SIGTERM)
        time.sleep(3)
