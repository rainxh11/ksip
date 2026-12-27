"""Search real, host-generated OTLP spans and correlating HEP observations."""
import base64
from collections import Counter
import json
import os
import signal
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from urllib.parse import urlencode

from check import decode
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "parking"))
import reload_wire
from observation_links import links, origin

grafana = "http://grafana:3000/api/"
grafana_password = os.environ.pop("KSIP_GRAFANA_PASSWORD")
prom = "datasources/proxy/uid/ksip-prom/api/v1/"
tempo = "datasources/proxy/uid/ksip-tempo/api/"
gate = reload_wire.gate
secrets = (gate.TOKEN, gate.PASSWORD, gate.BASIC, gate.PUSH_SECRET, gate.PUSH_TOKEN)


def query(path):
    auth = base64.b64encode(("admin:" + grafana_password).encode()).decode()
    req = urllib.request.Request(grafana + path, headers={"Authorization": "Basic " + auth,
                                                            "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as reply:
        data = reply.read()
        assert all(s.encode() not in data for s in secrets)
        return json.loads(data)


def eventually(action, timeout=50):
    until = time.monotonic() + timeout
    while True:
        try:
            result = action()
            if result:
                return result
        except OSError:
            if time.monotonic() >= until:
                raise
        assert time.monotonic() < until, "observation not indexed before deadline"
        time.sleep(1)


def spans(trace):
    return [span for batch in trace.get("batches", trace.get("resourceSpans", []))
            for scope in batch.get("scopeSpans", []) for span in scope["spans"]]


def attrs(span):
    return {v["key"]: v["value"]["stringValue"] for v in span["attributes"]}


def verify_traces(node):
    search = tempo + "search?" + urlencode({"q": '{ resource.service.instance.id = "' +
                                             node + '" && name = "ksip.deferred.resume" }'})
    hits = eventually(lambda: query(search).get("traces"))
    trace_id = hits[0]["traceID"]
    events = spans(query(tempo + "traces/" + trace_id))
    names = [s["name"] for s in events]
    print("Tempo events", names)
    assert {"sip.ingress", "sip.egress", "ksip.deferred.wait", "ksip.push.submit",
            "ksip.deferred.resume_requested", "ksip.deferred.resume"} <= set(names)
    assert names.count("ksip.push.submit") == names.count("ksip.deferred.resume") == 1
    wait, resume = [next(s for s in events if s["name"] == n) for n in
                    ("ksip.deferred.wait", "ksip.deferred.resume")]
    assert attrs(wait)["ksip.generation"] == attrs(resume)["ksip.generation"] == "1"
    assert attrs(wait)["ksip.wait_id"] == attrs(resume)["ksip.wait_id"]
    assert int(wait["startTimeUnixNano"]) < int(resume["startTimeUnixNano"])
    linked = resume["links"][0]
    link_id = linked["traceId"]
    if len(link_id) != 32:
        link_id = base64.b64decode(link_id).hex()
    assert link_id != trace_id
    registration = spans(query(tempo + "traces/" + link_id))
    assert any(s["name"] == "ksip.registrar.commit" and
               s["spanId"] == linked["spanId"] for s in registration)
    assert any(attrs(s).get("sip.method") == "REGISTER" for s in registration)
    assert any(attrs(s).get("network.transport") == "ws" for s in events)
    print("PASS Tempo wait, push, generation pin, distinct linked REGISTER and WS resume")
    return trace_id


def run():
    dashboard = eventually(lambda: query("dashboards/uid/ksip-observe"))
    assert len(dashboard["dashboard"]["panels"]) == 4
    assert query(prom + "rules")["data"]["groups"][0]["name"] == "ksip-observation"
    print("PASS Grafana dashboard and alert rules")
    with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(.2)
        node = "edge-" + os.urandom(5).hex()
        cfg = Path(tmp) / "observe.toml"
        cfg.write_text(f'''metrics="172.29.197.10:19400"
operator_dir="{tmp}"
[hep]
destination="127.0.0.1:{udp.getsockname()[1]}"
capture_id=1001
transport="udp"
[otel]
destination="172.29.197.20:4318"
node_id="{node}"
''')
        os.environ["KSIP_OBSERVABILITY"] = str(cfg)
        frames = []
        done = threading.Event()

        def receiver():
            while not done.is_set():
                try:
                    frames.append(udp.recv(65535))
                except socket.timeout:
                    pass

        thread = threading.Thread(target=receiver)
        thread.start()
        sys.argv = [__file__, "/cache/forge-target/debug/ksip", "/generations/allow.wasm",
                    "/generations/deny.wasm"]

        def check(*args):
            args_process, udp_port, pbx = args[2], args[4], args[6]
            reload_wire.legacy_scenario(*args)
            result = query(prom + "query?query=ksip_hep_sent")["data"]["result"]
            assert result and int(result[0]["value"][1]) > 0
            print("PASS Prometheus scrape through Grafana")
            trace_id = verify_traces(node)
            observed = [decode(b, expected_call=None) for b in frames.copy()]
            cid = next(r[15].split(b"Call-ID: ")[1].split(b"\r\n")[0].decode()
                       for r in observed if b"Call-ID: old-" in r[15])
            origins = ("https://homer.invalid", "https://grafana.invalid")
            urls = links(tmp, node, cid, *origins)
            assert "%40parking.invalid" in urls[0] and any(trace_id in u for u in urls[1:])
            assert all("token" not in u for u in urls)
            # An unrelated local UID must be stopped before the query parser.
            subprocess.run([sys.executable, "-c", """
import socket, sys
sock = socket.socket(socket.AF_UNIX)
try:
    sock.connect(sys.argv[1])
except PermissionError:
    sys.exit(0)
sys.exit(1)
""", str(Path(tmp) / "observe.sock")], user=65534, group=65534,
                           extra_groups=(), check=True, env={})
            for invalid in ("https://homer.invalid:0", "https://u:p@homer.invalid",
                            "http://homer.invalid", "https://homer.invalid/?token=x"):
                try:
                    origin(invalid)
                except ValueError:
                    continue
                raise AssertionError("unsafe operator origin")
            for scope, target in [("another-node", cid), (node, "missing"), (node, "a&token=x")]:
                try:
                    links(tmp, scope, target, *origins)
                except PermissionError:
                    continue
                raise AssertionError("unexpected trace lookup grant")
            print("PASS protected operator lookup, node scope and URL encoding")
            for panel in dashboard["dashboard"]["panels"]:
                for target in panel["targets"]:
                    results = query(prom + "query?" + urlencode({"query": target["expr"]}))
                    assert results["data"]["result"], panel["title"]
            print("PASS all six Grafana time series returned samples")
            # Force capture loss after the nominal checks without touching
            # routing configuration. A 256-byte cap rejects the sanitized frame.
            cfg.write_text(cfg.read_text().replace('transport="udp"',
                           'transport="udp"\nudp_max_datagram_bytes=256'))
            args_process.send_signal(signal.SIGUSR2)
            def counter(name):
                rows = query(prom + "query?query=ksip_hep_" + name)["data"]["result"]
                return rows and int(rows[0]["value"][1])
            eventually(lambda: counter("reloads"))
            request = gate.pbx_invite(udp_port, "overlimit@parking.invalid", "z9hG4bK-alert")
            pbx.sendto(request.encode(), (gate.HOST, udp_port))
            gate.recv_pbx(pbx, gate.status_for(180, "INVITE", "overlimit@parking.invalid"))
            pbx.sendto(gate.pbx_cancel(request).encode(), (gate.HOST, udp_port))
            gate.recv_pbx(pbx, gate.status_for(200, "CANCEL", "overlimit@parking.invalid"))
            final, peer = gate.recv_pbx(pbx, gate.status_for(487, "INVITE", "overlimit@parking.invalid"))
            pbx.sendto(gate.pbx_non2xx_ack(request, final).encode(), peer)
            eventually(lambda: counter("oversize"))
            eventually(lambda: any(a["labels"].get("alertname") == "KSIPObservationLoss"
                                   and a["state"] == "firing"
                                   for a in query(prom + "alerts")["data"]["alerts"]), 30)
            print("PASS induced HEP loss fired the alert while CANCEL and ACK succeeded")

        try:
            reload_wire.main(scenario=check, telemetry_lab=True)
        finally:
            done.set()
            thread.join()
        assert frames and all(s.encode() not in b for s in secrets for b in frames)
        records = [decode(b, expected_call=None) for b in frames]
        old = [r for r in records if b"Call-ID: old-" in r[15]]
        assert any(r[2] == b"\x11" and r[15].startswith(b"INVITE ") for r in old)
        assert sum(r[2] == b"\x06" and r[15].startswith(b"INVITE ") for r in old) == 1
        assert not any(r[2] == b"\x06" and b"Call-ID: cancel-" in r[15] for r in records)
        assert any(r[15].startswith(b"REGISTER ") for r in records)
        print("PASS independent capture, CANCEL, no duplicate branch, secrets absent", len(records))
        if os.environ.get("KSIP_LAB_HOMER") == "1":
            # Forward the exact verified frames once. Keep the original
            # endpoint metadata and timestamp, including retransmissions.
            groups = Counter()
            with socket.socket(type=socket.SOCK_DGRAM) as relay:
                for record, frame in zip(records, frames, strict=True):
                    payload = record[15]
                    call = payload.split(b"Call-ID: ")[1].split(b"\r\n")[0].decode()
                    method = payload.split(b"CSeq: ")[1].split(b"\r\n")[0].split()[1]
                    category = "registration" if method == b"REGISTER" else "call"
                    groups[category, call] += 1
                    assert relay.sendto(frame, ("172.29.197.21", 9060)) == len(frame)
            assert any(kind == "registration" for kind, _ in groups)
            assert any(cid.startswith("old-") for _, cid in groups)
            for (kind, cid), count in groups.items():
                print("CHECK", kind, cid, count)


if __name__ == "__main__":
    run()
