"""One ephemeral lab sequence. Only the designated SIP test peer can advance it."""
import os
from pathlib import Path
import signal
import socket

assert Path("/proc/1/exe").resolve() == Path("/target/debug/ksip")
with socket.socket() as listener:
    listener.settimeout(45)
    listener.bind(("172.29.78.10", 15200))
    listener.listen(1)
    connection, peer = listener.accept()
    with connection:
        assert peer[0] == "172.29.78.20"
        connection.settimeout(45)
        for step in (b"bad", b"activate", b"rollback", b"revoke"):
            assert connection.recv(1) == (b"v" if step == b"revoke" else step[:1])
            if step == b"revoke":
                os.kill(1, signal.SIGUSR1)
            else:
                name = "rollback" if step == b"rollback" else "activate"
                for suffix in ("", ".sig"):
                    data = Path("/deploy", name + suffix).read_bytes()
                    if step == b"bad" and suffix:
                        data = bytes(len(data))
                    Path("/tmp", "candidate.toml" + suffix).write_bytes(data)
                os.kill(1, signal.SIGHUP)
            connection.sendall(b"+")
