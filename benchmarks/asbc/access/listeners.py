"""Measure real server listeners from inside an isolated Linux Docker container."""
from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import sys
import time

import load
import subscriptions
from access_server_wire import Ws


def measure(operation, count):
    durations = []
    started = time.monotonic_ns()
    for _ in range(count):
        before = time.monotonic_ns()
        operation()
        durations.append(time.monotonic_ns() - before)
    elapsed = time.monotonic_ns() - started
    durations.sort()
    return dict(count=count, per_s=round(count * 1e9 / elapsed, 2),
                p95_ms=round(durations[math.ceil(count * .95) - 1] / 1e6, 3))


def listeners(target):
    with load.access_server(target, 512, service_token=subscriptions.SERVICE,
                            command_token=subscriptions.COMMAND) as (ws, pid, _), ExitStack() as clients:
        # Use fresh TCP connections for the read-only query, as required by the API.
        # An unregistered account must produce 412 and never trigger a notification.
        def query():
            subscriptions.command(5081, 412, event=None)

        def connect():
            peer = Ws(5080)
            clients.callback(peer.close)
            peers.append(peer)

        def ping_all():
            for peer in peers:
                peer.send("\r\n\r\n")
            for peer in peers:
                assert peer.recv() == "\r\n"

        peers = [ws]
        query()
        lookups = measure(query, 100)
        subscriptions.quiet(ws.sock)
        upgrades = measure(connect, 31)
        ping_all()
        threads = len(list(Path(f"/proc/{pid}/task").iterdir()))
        memory = round(load.memory_kib(pid) / 1024, 2)
        rounds = measure(ping_all, 64)
        return dict(target=target, lookups=lookups, upgrades=upgrades,
                    flows=len(peers), threads=threads, pss_mib=memory, keepalive_rounds=rounds)


if __name__ == "__main__":
    assert set(os.listdir("/sys/class/net")) == {"lo"} and Path("/.dockerenv").is_file()
    target, = sys.argv[1:]
    assert target in ("rust", "go", "csharp")
    print(json.dumps(listeners(target)))
