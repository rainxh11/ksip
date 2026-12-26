#!/usr/bin/env python3
"""Deterministic, bounded loopback-only UDP resilience gate for the real KSIP process."""
import random
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

SEED = 0x4B534950
DEST = ("127.0.0.1", 15060)
RATE = 6_000
SECONDS = 5
GLOBAL_SECONDS = 4
GLOBAL_SOURCES = 48


def request(token, extra=""):
    return (f"OPTIONS sip:health@localhost SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP 127.0.0.1:15061;branch=z9hG4bK-{token}\r\n"
            f"From: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\n"
            f"Call-ID: {token}@lab.invalid\r\nCSeq: 1 OPTIONS\r\n"
            f"Max-Forwards: 70\r\n{extra}Content-Length: 0\r\n\r\n").encode()


def endpoint(ip):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, 0))
    return sock


def health(sock, token, timeout=1):
    sock.sendto(request(token, "X-Unrecognized-Extension: synthetic\r\n"), DEST)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sock.settimeout(end - time.monotonic())
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            return False
        if peer == DEST and data.startswith(b"SIP/2.0 200 ") and f"Call-ID: {token}@lab.invalid\r\n".encode() in data:
            assert b"CSeq: 1 OPTIONS\r\n" in data
            return True
    return False


def malformed(seed):
    rng = random.Random(seed)
    for index in range(64):
        token = f"bad-{index}-{rng.getrandbits(32):08x}"
        valid = request(token)
        variants = (
            lambda b: b.replace(b"SIP/2.0\r\n", b"SIP/9.0\r\n", 1),
            lambda b: b.replace(b"Content-Length: 0", b"Content-Length: -1"),
            lambda b: b.replace(b"Content-Length: 0", b"Content-Length: 1"),
            lambda b: b.replace(b"Content-Length: 0", b"Content-Length: 0\r\nContent-Length: 0"),
            lambda b: b.replace(b"Max-Forwards: 70", b"Max-Forwards: -1"),
            lambda b: b.replace(b"Max-Forwards: 70", b"Bad Header: x"),
            lambda b: b.replace(b"Max-Forwards: 70", b"X-Binary: \xff"),
            lambda b: b.replace(b"Max-Forwards: 70", b"X-Binary: \x00"),
            lambda b: b[:-3],
            lambda b: b.replace(b"Max-Forwards: 70", b"X-Oversized: " + b"a" * 16400),
            lambda b: b.replace(b"Max-Forwards: 70", b"\r\n".join([b"X-Fill: a"] * 130)),
        )
        yield variants[index % len(variants)](valid)


def rss_kib(pid):
    with open(f"/proc/{pid}/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise AssertionError("server RSS unavailable")


def counter(log, name):
    lines = [line for line in log.splitlines() if "UDP admission counters" in line]
    assert len(lines) == 1, "missing or duplicate shutdown counter line"
    match = re.search(rf"\b{re.escape(name)}=((?:\d{{1,3}}(?:,\d{{3}})+|\d+))(?=\s|$)", lines[0])
    assert match, f"missing counter {name}"
    return int(match.group(1).replace(",", ""))


def main(binary):
    flood = endpoint("127.0.0.2")
    victim = endpoint("127.0.0.3")
    fuzz = endpoint("127.0.0.4")
    with tempfile.TemporaryFile(mode="w+b") as logs:
        proc = subprocess.Popen([binary, "--listen", "127.0.0.1:15060"], stdout=logs, stderr=subprocess.STDOUT, env={"NO_COLOR": "1", "PATH": "/usr/bin:/bin"})
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and proc.poll() is None:
                if health(victim, "startup", .2):
                    break
            else:
                raise AssertionError("server readiness failed")
            before = rss_kib(proc.pid)
            corpus = list(malformed(SEED))
            for packet in corpus:
                fuzz.sendto(packet, DEST)
            fuzz.settimeout(.4)
            try:
                data, _ = fuzz.recvfrom(65535)
                raise AssertionError(f"malformed input unexpectedly produced {data[:60]!r}")
            except TimeoutError:
                pass
            assert health(victim, "post-fuzz"), "server did not recover after malformed input"

            sent = [0]
            duration = [0.0]
            failures = []
            started = threading.Event()
            def run_flood():
                start = time.monotonic()
                started.set()
                try:
                    while True:
                        now = time.monotonic()
                        if now - start >= SECONDS:
                            break
                        target = int((now - start) * RATE)
                        if sent[0] <= target:
                            flood.sendto(b"malformed", DEST)
                            sent[0] += 1
                        else:
                            time.sleep(.0001)
                except OSError as error:
                    failures.append(str(error))
                finally:
                    duration[0] = time.monotonic() - start
            thread = threading.Thread(target=run_flood, daemon=True)
            thread.start(); assert started.wait(1), "flood did not start"
            probes = 0
            for i in range(20):
                probes += health(victim, f"victim-{i}", .2)
                time.sleep(.2)
            thread.join(SECONDS + 2)
            assert not thread.is_alive(), "flood exceeded deadline"
            assert not failures and duration[0] >= SECONDS, f"flood interrupted: {failures}, {duration[0]}s"
            assert sent[0] >= RATE * (SECONDS - 1), f"insufficient sustained load: {sent[0]}"
            assert probes >= 18, f"independent source failed during load: {probes}/20"
            assert proc.poll() is None, "server exited during load"
            time.sleep(1.1)
            assert health(victim, "recovery"), "server failed recovery health check"
            assert health(flood, "source-recovery"), "flood source did not recover"

            # Spread traffic across independent loopback IPs so per-source buckets
            # cannot explain an observed global-limit counter.
            sources = [endpoint(f"127.0.1.{i}") for i in range(1, GLOBAL_SOURCES + 1)]
            global_sent = 0
            start = time.monotonic()
            try:
                while time.monotonic() - start < GLOBAL_SECONDS:
                    target = int((time.monotonic() - start) * RATE)
                    if global_sent <= target:
                        sources[global_sent % len(sources)].sendto(b"malformed", DEST)
                        global_sent += 1
                    else:
                        time.sleep(.0001)
            finally:
                for source in sources:
                    source.close()
            assert global_sent >= RATE * (GLOBAL_SECONDS - 1), f"insufficient distributed load: {global_sent}"
            time.sleep(1.1)
            assert health(victim, "global-recovery"), "global bucket did not recover"
            after = rss_kib(proc.pid)
            assert after - before < 65536, f"RSS increased by {after-before} KiB"
        finally:
            failed = sys.exc_info()[0] is not None
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
            logs.seek(0)
            output = logs.read().decode("utf-8", errors="replace")
            if failed:
                print(output, file=sys.stderr)
            flood.close(); victim.close(); fuzz.close()
        assert proc.returncode == 0, f"server exit {proc.returncode}\n{output}"
        limited = counter(output, "source_limited")
        preparse = counter(output, "preparse_limited")
        global_limited = counter(output, "global_limited")
        assert limited > 0, f"normal per-source cap was not observed\n{output}"
        assert preparse > 0, f"preparse cap was not observed\n{output}"
        assert global_limited > 0, f"global cap was not observed\n{output}"
        print(f"PASS seed={SEED} malformed={len(corpus)} flood_sent={sent[0]} duration_s={SECONDS} global_sent={global_sent} global_sources={GLOBAL_SOURCES} global_duration_s={GLOBAL_SECONDS} source_limited={limited} preparse_limited={preparse} global_limited={global_limited} independent={probes}/20 recovery=200 rss_before_kib={before} rss_after_kib={after}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: p0_stress.py KSIP_BINARY")
    main(sys.argv[1])
