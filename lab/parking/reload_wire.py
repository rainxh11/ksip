"""Signed generation swaps while real access-profile calls are parked.

Requires Docker network isolation and synthetic identities. The telemetry and
external-service runners can select their dedicated internal, gateway-free bridges.
"""
import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import parking_wire as gate
import access_server_wire as base


def listener_ports(introspection_port, gateway_port):
    # Linux can allocate the same number independently for TCP and UDP.
    # The access profile also disallows overlap across protocols.
    occupied = {base.PBX_PORT, introspection_port, gateway_port}
    for _ in range(16):
        udp = base.free_port(socket.SOCK_DGRAM)
        ws = base.free_port()
        if udp != ws and occupied.isdisjoint((udp, ws)):
            return udp, ws
    raise RuntimeError("could not allocate distinct access listener ports")


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)


def sign(root, key, expected, generation, component):
    content = (root / component).read_bytes()
    digest = hashlib.sha256(b'{"domain":"local.sip"}').hexdigest()
    manifest = (f'expected={expected}\ngeneration={generation}\ncomponent="{component}"\n'
                f'sha256="{hashlib.sha256(content).hexdigest()}"\nconfig_digest="{digest}"\n'
                'state_schema=1\nworld="ksip:routing/router@0.1.0"\n')
    temporary = root / "candidate.next"
    signature = root / "candidate.next.sig"
    temporary.write_text(manifest)
    run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(temporary), "-out", str(signature))
    assert signature.stat().st_size == 64
    os.replace(signature, root / "candidate.toml.sig")
    os.replace(temporary, root / "candidate.toml")


def wait_log(path, text, count, process, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.read_text(errors="replace").count(text) >= count:
            return
        if process.poll() is not None:
            raise AssertionError("server exited during generation test")
        time.sleep(.05)
    raise AssertionError(f"missing log event {text!r}")


def response(code, call_id):
    return gate.status_for(code, "INVITE", call_id)


def legacy_scenario(root, key, process, logpath, udp, ws_port, pbx, clients):
    old_id = "old-" + secrets.token_hex(6) + "@parking.invalid"
    old = gate.pbx_invite(udp, old_id, "z9hG4bK-old")
    cancel_id = "cancel-" + secrets.token_hex(6) + "@parking.invalid"
    cancelled = gate.pbx_invite(udp, cancel_id, "z9hG4bK-cancel-old")
    for message, call_id in ((old, old_id), (cancelled, cancel_id)):
        pbx.sendto(message.encode(), (gate.HOST, udp))
        gate.recv_pbx(pbx, response(180, call_id)); gate.wait_event("invite", call_id)
    print("PASS two generation-1 native waits committed", flush=True)
    sign(root, key, 1, 2, "deny.wasm"); os.kill(process.pid, signal.SIGHUP)
    wait_log(logpath, "Routing generation activated", 2, process)
    denied_id = "denied-" + secrets.token_hex(6) + "@parking.invalid"
    denied = gate.pbx_invite(udp, denied_id, "z9hG4bK-denied")
    pbx.sendto(denied.encode(), (gate.HOST, udp))
    forbidden, _ = gate.recv_pbx(pbx, response(403, denied_id))
    pbx.sendto(gate.pbx_non2xx_ack(denied, forbidden).encode(), (gate.HOST, udp))
    time.sleep(.2); assert not gate.events("invite", denied_id)
    print("PASS generation 2 denies new offline request", flush=True)
    # A failed signed candidate must preserve the deny generation.
    sign(root, key, 1, 3, "allow.wasm"); os.kill(process.pid, signal.SIGHUP)
    wait_log(logpath, "Routing generation rejected", 1, process)
    sign(root, key, 2, 3, "allow.wasm"); os.kill(process.pid, signal.SIGHUP)
    wait_log(logpath, "Routing generation activated", 3, process)
    print("PASS invalid candidate preserves generation; generation 3 activates", flush=True)
    pbx.sendto(old.encode(), (gate.HOST, udp))
    gate.recv_pbx(pbx, response(180, old_id)); assert len(gate.events("invite", old_id)) == 1
    pbx.sendto(gate.pbx_cancel(cancelled).encode(), (gate.HOST, udp))
    gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", cancel_id))
    terminated, _ = gate.recv_pbx(pbx, response(487, cancel_id))
    pbx.sendto(gate.pbx_non2xx_ack(cancelled, terminated).encode(), (gate.HOST, udp))
    gate.wait_event("cancel", cancel_id)
    resumed = base.Ws(ws_port); clients.append(resumed)
    gate.register(resumed, pbx, 2, wake=hashlib.sha256(old_id.encode()).hexdigest())
    branch = resumed.recv(); assert branch.startswith("INVITE ") and base.fields(branch, "Call-ID") == [old_id]
    rr = base.fields(branch, "Record-Route"); assert len(rr) == 1
    accepted_ws = base.pbx_reply(branch, 200, f"Contact: <sip:m-alice@browser.invalid;transport=ws>\r\nRecord-Route: {rr[0]}\r\n").decode()
    resumed.send(accepted_ws)
    accepted, _ = gate.recv_pbx(pbx, response(200, old_id))
    pbx.sendto(gate.pbx_in_dialog("ACK", accepted, 1, pbx).encode(), (gate.HOST, udp))
    assert resumed.recv().startswith("ACK ")
    resumed.send(gate.ws_bye(branch, accepted_ws))
    bye, peer = gate.recv_pbx(pbx, lambda m: m.startswith("BYE ") and base.fields(m,"Call-ID") == [old_id])
    pbx.sendto(base.pbx_reply(bye, 200), peer)
    assert resumed.recv().startswith("SIP/2.0 200 ")
    gate.wait_event("cancel", old_id)
    assert len(gate.events("invite", old_id)) == len(gate.events("invite", cancel_id)) == 1
    print("PASS generation-1 wait resumes and sibling cancels after two reloads", flush=True)
    resumed.close(); clients.remove(resumed); time.sleep(.5)
    new_id = "new-" + secrets.token_hex(6) + "@parking.invalid"
    new = gate.pbx_invite(udp, new_id, "z9hG4bK-new")
    pbx.sendto(new.encode(), (gate.HOST, udp))
    gate.recv_pbx(pbx, response(180, new_id)); gate.wait_event("invite", new_id)
    pbx.sendto(gate.pbx_cancel(new).encode(), (gate.HOST, udp))
    gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", new_id))
    terminated, _ = gate.recv_pbx(pbx, response(487, new_id))
    pbx.sendto(gate.pbx_non2xx_ack(new, terminated).encode(), (gate.HOST, udp))
    gate.wait_event("cancel", new_id)
    print("PASS generation-3 policy handles new wait", flush=True)
    wait_log(logpath, "Routing generation retired", 2, process, timeout=40)
    retired = [line for line in logpath.read_text(errors="replace").splitlines() if "Routing generation retired" in line]
    assert any("generation=1" in line for line in retired)
    assert any("generation=2" in line for line in retired)
    print("PASS old generation leases retire after native state drains", flush=True)
    print("PASS 6 isolated access reload scenarios", flush=True)


def main(scenario=legacy_scenario, components=("allow.wasm", "deny.wasm"), *,
         after_crash=None, initial_records=0, initial_ids=(), journal_max_ids=None,
         telemetry_lab=False, fixed_component=False, external_lab=False, via_privacy=False):
    interfaces = set(os.listdir("/sys/class/net"))
    isolated = interfaces == {"lo"}
    if telemetry_lab and external_lab:
        raise ValueError("choose one internal lab")
    if (telemetry_lab or external_lab) and interfaces == {"lo", "eth0"}:
        subnet, address = (("004D1DAC", "172.29.77.30") if external_lab else
                           ("00C51DAC", "172.29.197.10"))
        routes = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:]]
        isolated = (len(routes) == 1 and routes[0][:3] == ["eth0", subnet, "00000000"]
                    and routes[0][7] == "00FFFFFF"
                    and socket.gethostbyname(socket.gethostname()) == address
                    and not any(line.split()[-1] != "lo" for line in
                                Path("/proc/net/if_inet6").read_text().splitlines()))
    if not Path("/.dockerenv").is_file() or not isolated:
        raise SystemExit("run only inside Docker --network none")
    if len(sys.argv) != len(components) + 2:
        raise SystemExit("usage: " + sys.argv[0] + " KSIP_BINARY " + " ".join(components))
    with tempfile.TemporaryDirectory(prefix="ksip-park-reload-") as temporary:
        root = Path(temporary); root.chmod(0o700)
        if initial_records or initial_ids:
            assert 0 <= initial_records and initial_records + len(initial_ids) <= 1048576
            journal = root / "push.journal"
            with journal.open("xb") as stream:
                journal.chmod(0o600)
                for reservation in initial_ids:
                    stream.write(reservation.encode("ascii") + b"\n")
                for i in range(initial_records):
                    stream.write(f"seed-{i:04d}\n".encode())
        (root / "router.wasm").write_bytes(Path(sys.argv[2]).read_bytes())
        for name, path in zip(components, sys.argv[2:]):
            (root / name).write_bytes(Path(path).read_bytes())
        key = root / "test-only-key.pem"; public = root / "test-only-pub.der"
        reload_config = ""
        if fixed_component:
            assert len(components) == 1 and isolated and interfaces == {"lo"} and after_crash is None
        else:
            run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
            run("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(public))
            der = public.read_bytes()
            assert len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100")
            (root / "signing.pub").write_bytes(der[-32:]); public.unlink()
            reload_config = """[reload]
public_key='signing.pub'
manifest='candidate.toml'
fallback_on_trap=false"""
        credentials = root / "credentials.json"
        credentials.write_text(__import__("json").dumps({"version":1,"created_at_unix":int(time.time()),"accounts":[{"username":"m-alice.blue","password":gate.PASSWORD}]}))
        credentials.chmod(0o600)
        pbx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); pbx.bind((gate.HOST, base.PBX_PORT)); pbx.settimeout(5)
        introspection = ThreadingHTTPServer((gate.HOST, 0), base.Introspection)
        gateway = ThreadingHTTPServer((gate.HOST, 0), gate.Gateway)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (introspection, gateway)]
        for thread in threads: thread.start()
        udp, ws_port = listener_ports(introspection.server_port, gateway.server_port)
        cfg = root / "server.toml"
        journal_limit = "" if journal_max_ids is None else f"journal_max_ids={journal_max_ids}"
        cfg.write_text(f'''[server]
listen='{gate.HOST}:{udp}'
workers=1
queue_capacity=16
[routing]
component='router.wasm'
{"profile='csharp-access'" if fixed_component and os.getenv("KSIP_TEST_CSHARP_ACCESS") == "1" else ""}
[application]
domain='local.sip'
[websocket]
ws_listen='{gate.HOST}:{ws_port}'
allowed_origins=[]
[access]
hide_via_topology={str(via_privacy).lower()}
dial_users=['100']
ws_advertised='{gate.HOST}:{ws_port}'
advertised='{gate.HOST}:{udp}'
upstream='{gate.HOST}:{base.PBX_PORT}'
allowed_sip_domain='local.sip'
upstream_realm='pbx.invalid'
credential_snapshot='credentials.json'
credential_max_age_seconds=300
pending_capacity=16
registration_timeout_ms=4000
[[access.accounts]]
sip_user='m-alice'
identity_name='alice'
tenant_code='blue'
upstream_username='m-alice.blue'
[access.introspection]
endpoint='{gate.HOST}:{introspection.server_port}'
path='/introspect'
tenant_header='X-Tenant-Id'
basic_secret_ref='env:KSIP_TEST_BASIC'
issuer='https://issuer.invalid'
audience='ksip'
timeout_ms=2000
trusted_isolated_network=true
[access.push]
parking_host='park.invalid'
journal_path='{root / 'push.journal'}'
{journal_limit}
endpoint='{gate.HOST}:{gateway.server_port}'
hmac_secret_ref='env:KSIP_TEST_PUSH'
timeout_ms=2000
trusted_isolated_network=true
{reload_config}
''')
        logpath = root / "server.log"
        env = {**os.environ, "KSIP_TEST_BASIC":gate.BASIC, "KSIP_TEST_PUSH":gate.PUSH_SECRET,
               "NO_COLOR":"1", "CONSOLE_LOG_SHOW_EXTRA_FIELDS":"true"}
        clients = []
        with logpath.open("w+b") as output:
            command = [sys.argv[1], "--config", str(cfg)]

            def seed(start_number):
                if not fixed_component:
                    wait_log(logpath, "Routing generation activated", start_number, process)
                until = time.monotonic() + 20
                while True:
                    try:
                        client = base.Ws(ws_port); clients.append(client); break
                    except (OSError, ConnectionError):
                        assert time.monotonic() < until
                        time.sleep(.05)
                gate.register(client, pbx, start_number, full=True); gate.wait_binding()
                client.close(); clients.remove(client); time.sleep(.5)

            process = subprocess.Popen(command, env=env, stdout=output, stderr=output)
            try:
                seed(1)
                scenario(root, key, process, logpath, udp, ws_port, pbx, clients)
                if after_crash is not None:
                    assert not clients and process.poll() is None
                    process.kill()
                    assert process.wait(timeout=5) == -signal.SIGKILL
                    # Preserve the journal and gateway call history across process loss.
                    with gate.Gateway.lock:
                        gate.Gateway.requests[:] = [entry for entry in gate.Gateway.requests
                                                    if entry[1] == "/internal/v1/call-events"]
                    process = subprocess.Popen(command, env=env, stdout=output, stderr=output)
                    seed(2)
                    after_crash(root, key, process, logpath, udp, ws_port, pbx, clients)
            finally:
                for client in clients: client.close()
                process.terminate()
                try: process.wait(timeout=8)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
                introspection.shutdown(); gateway.shutdown()
                for thread in threads: thread.join(timeout=3)
                introspection.server_close(); gateway.server_close(); pbx.close()
                output.flush(); output.seek(0); data=output.read()
                assert all(secret.encode() not in data for secret in (gate.TOKEN,gate.PASSWORD,gate.BASIC,gate.PUSH_SECRET,gate.PUSH_TOKEN)), "secret in output"
                if process.returncode not in (0,-15):
                    raise AssertionError(f"server exit {process.returncode}: {data.decode(errors='replace')[-3000:]}")

if __name__ == "__main__":
    main()
