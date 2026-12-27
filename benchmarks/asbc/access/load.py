"""Answered inbound calls through an authenticated, registered WS flow."""
from collections import Counter
from contextlib import contextmanager
import csv
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time

import access_server_wire as wire


@contextmanager
def access_server(target, limit, publish=None, max_age=300, *, topology=False, service_token=None,
                  failover=False, command_token=None, tenant_auth=None, push=None):
    with TemporaryDirectory() as directory, wire.ThreadingHTTPServer(
        (wire.HOST, 0), tenant_auth or wire.Introspection
    ) as auth:
        base = Path(directory)
        thread = threading.Thread(target=auth.serve_forever, daemon=True)
        thread.start()
        (base / "policy.wasm").write_bytes(Path("/policy.wasm").read_bytes())
        snapshot = base / "credentials.json"
        if publish is None:
            snapshot.write_text(json.dumps({
                "version": 1, "created_at_unix": int(time.time()),
                "accounts": [{"username": "m-alice.blue", "password": wire.PASSWORD}],
            }))
            snapshot.chmod(0o600)
        elif not publish(snapshot):
            raise RuntimeError("no current upstream credentials")
        second = """[[access.accounts]]
sip_user = "m-bob"
identity_name = "bob"
tenant_code = "green"
upstream_username = "m-bob.green"
""" if tenant_auth else ""
        config = base / "server.toml"
        config.write_text(f"""[server]
listen = "127.0.0.1:5060"
workers = 1
queue_capacity = 16
[routing]
component = "policy.wasm"
{"profile = 'csharp-access'" if target == "csharp" else ""}
[application]
domain = "local.sip"
[websocket]
ws_listen = "127.0.0.1:5080"
allowed_origins = []
[access]
hide_via_topology = {str(topology).lower()}
max_transactions_per_flow = {limit}
dial_users = ["100"]
{"tenant_dial_users = { blue = ['100'], green = ['100'] }" if tenant_auth else ""}
ws_advertised = "127.0.0.1:5080"
advertised = "127.0.0.1:5060"
upstream = "127.0.0.1:5090"
allowed_sip_domain = "local.sip"
upstream_realm = "pbx.invalid"
credential_snapshot = "credentials.json"
credential_max_age_seconds = {max_age}
pending_capacity = 16
registration_timeout_ms = 4000
[[access.accounts]]
sip_user = "m-alice"
identity_name = "alice"
tenant_code = "blue"
upstream_username = "m-alice.blue"
{second}[access.introspection]
endpoint = "127.0.0.1:{auth.server_port}"
path = "/introspect"
tenant_header = "X-Tenant-Id"
basic_secret_ref = "env:KSIP_TEST_BASIC"
issuer = "https://issuer.invalid"
audience = "ksip"
timeout_ms = 2000
trusted_isolated_network = true
""")
        env = dict(os.environ, KSIP_TEST_BASIC=wire.BASIC)
        if push:
            port, secret = push
            env["KSIP_TEST_PUSH"] = secret
            with config.open("a") as stream:
                stream.write(f"""[access.push]
parking_host = "park.invalid"
journal_path = "{base / 'push.journal'}"
endpoint = "127.0.0.1:{port}"
hmac_secret_ref = "env:KSIP_TEST_PUSH"
timeout_ms = 2000
trusted_isolated_network = true
""")
        if service_token:
            env["KSIP_TEST_FEATURE_TOKEN"] = service_token
            with config.open("a") as stream:
                stream.write("""[access.feature_events]
listen = "127.0.0.1:5092"
notifier = "127.0.0.1:5091"
service_token_ref = "env:KSIP_TEST_FEATURE_TOKEN"
trusted_isolated_network = true
""")
                if failover:
                    stream.write('backup_notifier = "127.0.0.1:5093"\n')
                if command_token:
                    env["KSIP_TEST_COMMAND"] = command_token
                    stream.write("""[access.feature_events.command]
listen = "127.0.0.1:5081"
token_ref = "env:KSIP_TEST_COMMAND"
sip_user = "m-alice"
tenant_code = "blue"
""")
        refresh_at = time.monotonic() + max_age / 3
        server = subprocess.Popen(["/usr/local/bin/ksip", "--config", str(config)],
                                  env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws = None
        try:
            deadline = time.monotonic() + 45
            while server.poll() is None and time.monotonic() < deadline:
                # A cold component can take longer to compile than the lab's
                # short credential lease. Renew only from a fresh DB read.
                if publish and time.monotonic() >= refresh_at:
                    if not publish(snapshot):
                        raise RuntimeError("directory unavailable during startup")
                    refresh_at = time.monotonic() + max_age / 3
                try:
                    ws = wire.Ws(5080)
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            assert ws, f"WS listener unavailable (server exit {server.poll()})"
            yield ws, server.pid, snapshot
        finally:
            if ws:
                ws.close()
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=5)
            auth.shutdown()
            thread.join(timeout=2)


@contextmanager
def registered_ksip(target, limit=64):
    with access_server(target, limit) as (ws, pid, _):
        with socket.socket(type=socket.SOCK_DGRAM) as pbx:
            pbx.bind((wire.HOST, wire.PBX_PORT))
            pbx.settimeout(5)
            # Both timed profiles start from the same trusted PBX confirmation.
            ws.send(wire.request("REGISTER", 1))
            raw, peer = wire.recv_register(pbx)
            first = raw.decode()
            assert "m-alice.blue" in first and wire.TOKEN not in first
            assert not wire.fields(first, "Authorization")
            contact, = wire.fields(first, "Contact")
            pbx.sendto(wire.pbx_reply(first, 200, f"Expires: 60\r\nContact: {contact}\r\n"), peer)
            reply = ws.recv()
            assert reply.startswith("SIP/2.0 200 ") and wire.TOKEN not in reply
            assert wire.Introspection.seen == [True]
        yield ws, pid


def memory_kib(pid):
    # Sum all router processes once. PSS apportions shared pages.
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    fields = Path(f"/proc/{pid}/smaps_rollup").read_text()
    size = int(re.search(r"(?m)^Pss:\s+(\d+)", fields).group(1))
    return size + sum(memory_kib(int(child)) for child in children)


def respond(ws, states, counts, topology):
    message = ws.recv()
    method = message.split()[0]
    cid, = wire.fields(message, "Call-ID")
    assert not wire.fields(message, "Authorization")
    assert not wire.fields(message, "X-Authorization-JWT")
    if topology:
        vias = wire.fields(message, "Via") + wire.fields(message, "v")
        assert vias and "127.0.0.1:5090" not in " ".join(vias), "PBX Via exposed"
        assert "z9hG4bK-origin-" not in message, "PBX branch exposed"
        if method == "INVITE":
            assert wire.fields(message, "Contact") == ["<sip:m-alice@127.0.0.1:5060>"], "PBX Contact exposed"
            assert not wire.fields(message, "m")
    expected = {"INVITE": None, "ACK": "INVITE", "BYE": "ACK"}
    assert method in expected and states.get(cid) == expected[method], "duplicate or out-of-order request"
    states[cid] = method
    counts[method] += 1
    if method == "ACK":
        return
    extra = ""
    if method == "INVITE":
        routes = wire.fields(message, "Record-Route")
        assert routes, "missing route set"
        extra = "".join(f"Record-Route: {route}\r\n" for route in routes)
        extra += "Contact: <sip:m-alice@browser.invalid;transport=ws>\r\n"
    ws.send(wire.pbx_reply(message, 200, extra).decode())


def measure(ws, pid, target, calls, rate, *, topology=False):
    duration = math.ceil(calls / rate)
    scenario = Path("/access/inbound.xml")
    if topology:
        template = scenario.read_text()
        assert template.count("branch=[branch]") == 3
        scenario = Path("tagged.xml")
        template = template.replace("branch=[branch]", "branch=z9hG4bK-origin-[branch]")
        original = '<recv response="200" rrs="true" rtd="true" />'
        assert template.count(original) == 1
        checked = """<recv response="200" rrs="true" rtd="true">
    <action>
      <ereg regexp="&lt;sip:m-alice[.]blue@127[.]0[.]0[.]1:5060&gt;" search_in="hdr" header="Contact:" check_it="true" assign_to="1" />
    </action>
  </recv>"""
        template = template.replace(original, checked)
        scenario.write_text(template.replace("</scenario>", '<Reference variables="1" />\n</scenario>'))
    cmd = ["sipp", "127.0.0.1:5060", "-i", "127.0.0.1", "-p", "5090",
           "-sf", str(scenario), "-m", str(calls), "-r", str(rate),
           "-nostdin", "-timeout", f"{duration+8}s", "-timeout_error", "-recv_timeout", "3000",
           "-trace_stat", "-stf", "caller.csv", "-trace_rtt", "-rtt_freq", "1"]
    states, counts = {}, Counter()
    samples = [memory_kib(pid)]
    start = time.monotonic()
    next_sample = start + .1
    with subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as caller:
        try:
            while caller.poll() is None:
                if time.monotonic() > start + duration + 12:
                    raise TimeoutError("caller did not terminate")
                if time.monotonic() >= next_sample:
                    samples.append(memory_kib(pid))
                    next_sample += .1
                if select.select([ws.sock], [], [], .01)[0]:
                    respond(ws, states, counts, topology)
        finally:
            if caller.poll() is None:
                caller.kill()
    elapsed = time.monotonic() - start
    with open("caller.csv") as stream:
        stats = list(csv.DictReader(stream, delimiter=";"))[-1]
    successful = int(stats["SuccessfulCall(C)"])
    failed = int(stats["FailedCall(C)"])
    rtts = []
    for path in Path(".").glob("*_rtt.csv"):
        with path.open() as stream:
            rtts.extend(float(r["response_time_ms"]) for r in csv.DictReader(stream, delimiter=";"))
    rtts.sort()
    clean = (caller.returncode == failed == 0 and successful == calls == len(states) == len(rtts)
             and counts == Counter(INVITE=calls, ACK=calls, BYE=calls))
    return dict(target=target, calls=calls, rate=rate, successful=successful, failed=failed,
                caller_exit=caller.returncode, received=counts, elapsed_s=round(elapsed, 3),
                calls_s=round(successful / elapsed, 2), requests_s=round(sum(counts.values()) / elapsed, 2),
                p95_ms=rtts[math.ceil(len(rtts)*.95)-1] if rtts else None,
                peak_pss_mib=round(max(samples)/1024, 2), samples=len(samples), clean=clean)


if __name__ == "__main__":
    assert set(os.listdir("/sys/class/net")) == {"lo"} and Path("/.dockerenv").is_file()
    target, calls, rate, *options = sys.argv[1:]
    limit = int(options[0]) if options else 64
    assert len(options) <= 1 and 1 <= limit <= 512
    assert target in ("rust", "go", "csharp", "kamailio")
    assert 1 <= int(calls) <= 5000 and 1 <= int(rate) <= 500 and int(calls)/int(rate) <= 45
    if target == "kamailio":
        from kamailio.wire import registered_client
        client = registered_client()
    else:
        client = registered_ksip(target, limit)
    with client as (ws, pid):
        result = measure(ws, pid, target, int(calls), int(rate))
    result["transactions_per_flow"] = None if target == "kamailio" else limit
    print(json.dumps(result))
