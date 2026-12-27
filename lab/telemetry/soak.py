"""Ten-minute exporter lifecycle test with no dependencies beyond check.py."""
import socket
import tempfile
import time
from pathlib import Path

from check import HOST, config, metrics, pair, probe, server, wait_for


def resources(pid):
    root = Path("/proc") / str(pid)
    rss = int((root / "statm").read_text().split()[1])
    return len(list((root / "task").iterdir())), len(list((root / "fd").iterdir())), rss


def run():
    with tempfile.TemporaryDirectory() as tmp, server(tmp, require_revocation=False) as reload, \
            socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket() as refused:
        client.bind((HOST, 0))
        client.settimeout(2)
        refused.bind((HOST, 0))
        baseline = probe(client)
        before = resources(reload.pid)
        samples = []
        start = time.monotonic()
        for cycle in range(60):
            # Each iteration opens a new collector socket then takes it away.
            with socket.socket(type=socket.SOCK_DGRAM) as collector:
                collector.bind((HOST, 0))
                collector.settimeout(1)
                reload(config(collector.getsockname()[1], "udp"))
                for _ in range(25):
                    assert probe(client) == baseline
                    pair([collector.recv(4096), collector.recv(4096)], client.getsockname())
                    time.sleep(.1)
            reload(config(refused.getsockname()[1]))
            for _ in range(25):
                assert probe(client) == baseline
                time.sleep(.1)
            wait_for("unavailable", (cycle + 1) * 50)
            reload("")
            state = metrics()
            assert state["bytes"] == state["retained"] == state["worker_errors"] == 0
            assert state["admitted"] == state["attempted"] == state["dequeued"] == 100 * (cycle + 1)
            assert state["sent"] == state["unavailable"] == 50 * (cycle + 1)
            samples.append(resources(reload.pid))
            assert samples[-1][:2] == before[:2], (before, samples[-1])
            if cycle % 10 == 9:
                print("PASS cycles", cycle + 1, "reloads", state["reloads"],
                      "threads/fds/resident pages", samples[-1], flush=True)
            time.sleep(max(0, start + (cycle + 1) * 10 - time.monotonic()))
        assert max(s[2] for s in samples) - samples[0][2] < 2048
        print("PASS 3000 OPTIONS, 3000 decoded frames, 3000 unavailable, 180 reloads",
              "seconds", round(time.monotonic() - start, 2), "resident pages",
              samples[0][2], max(s[2] for s in samples), samples[-1][2])


if __name__ == "__main__":
    run()
