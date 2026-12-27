"""Prove post-commit gateway uncertainty never becomes a replay instruction."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "parking"))
import push_outcome_wire as push
import resume_wire
import deferred_churn_wire


def exercise(mode):
    events = []
    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.path == "/v1/traces"
            payload = self.rfile.read(int(self.headers["Content-Length"]))
            gate = push.gate
            for secret in (gate.TOKEN, gate.PASSWORD, gate.PUSH_SECRET, gate.PUSH_TOKEN):
                assert secret.encode() not in payload
            for resource in json.loads(payload)["resourceSpans"]:
                for scope in resource["scopeSpans"]:
                    events.extend(scope["spans"])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_):
            pass

    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Receiver) as sink:
        cfg = Path(tmp) / "observe.toml"
        cfg.write_text(f'[otel]\nnode_id="effects"\ndestination="127.0.0.1:{sink.server_port}"\n')
        os.environ["KSIP_OBSERVABILITY"] = str(cfg)
        with push.gate.Gateway.lock:
            push.gate.Gateway.requests.clear()
            push.gate.Gateway.error = None
        thread = threading.Thread(target=sink.serve_forever, kwargs={"poll_interval": .05})
        thread.start()
        try:
            names = ("allow.wasm",)
            scenario = push.scenario(mode) if mode != "trap" else resume_wire.scenario
            if mode == "trap":
                names += ("deny-inbound.wasm", "trap-inbound.wasm")
            elif mode == "churn":
                scenario = deferred_churn_wire.scenario
                names = ("typed-fork-allow.wasm",)
            sys.argv = [__file__, "/cache/forge-target/debug/ksip", *("/generations/" + n for n in names)]
            push.shared.main(scenario, names)
        finally:
            sink.shutdown()
            thread.join()

    def attrs(span):
        return {item["key"]: item["value"]["stringValue"] for item in span["attributes"]}

    if mode == "churn":
        for name, count in (("ksip.deferred.wait", 12), ("ksip.push.submit", 12),
                            ("ksip.deferred.cancel_received", 10),
                            ("ksip.deferred.expired", 1), ("ksip.deferred.resume", 1)):
            hits = [s for s in events if s["name"] == name]
            assert len(hits) == len({s["traceId"] for s in hits}) == count, (name, len(hits))
        expiry = next(s for s in events if s["name"] == "ksip.deferred.expired")
        trace = [s for s in events if s["traceId"] == expiry["traceId"]]
        assert any(s["name"] == "sip.egress" and attrs(s).get("sip.status") == "504" for s in trace)
        assert not any(s["name"] == "ksip.deferred.resume" for s in trace)
        assert attrs(expiry)["ksip.generation"] == "3"
        print("PASS 12 distinct traces, 10 cancellations, one generation-3 expiry and one recovery")
        return
    expected = {"zero": "ksip.push.no_targets", "unknown": "ksip.push.unknown",
                "trap": "ksip.wasm.failed"}[mode]
    related = [s for s in events if s["name"] == expected]
    assert len(related) == 1, (mode, [s["name"] for s in events])
    trace = [s for s in events if s["traceId"] == related[0]["traceId"]]
    names = [s["name"] for s in trace]
    if mode == "trap":
        assert any(s["name"] == "sip.egress" and attrs(s).get("sip.status") == "503" for s in trace)
    else:
        assert names.count("ksip.push.submit") == names.count("ksip.deferred.wait") == 1
        submit = next(s for s in trace if s["name"] == "ksip.push.submit")
        assert attrs(submit)["ksip.wait_id"] == attrs(related[0])["ksip.wait_id"]
        assert sum(s["name"] == "sip.ingress" and attrs(s).get("sip.method") == "INVITE"
                   for s in trace) >= 2
    branches = [s for s in trace if s["name"] == "sip.egress" and
                attrs(s).get("sip.method") == "INVITE" and "sip.status" not in attrs(s)]
    assert len(branches) == int(mode == "unknown")
    print("PASS trace", expected, "outgoing branches", len(branches))


if __name__ == "__main__":
    for case in (("churn",) if sys.argv[1:] == ["--churn"] else ("zero", "unknown", "trap")):
        exercise(case)
