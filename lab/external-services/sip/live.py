"""Verify the validated live frames and span batches in independent backends."""
import base64
from collections import Counter
import json
import os
import socket
import time
import urllib.request


def query(path, token):
    req = urllib.request.Request("http://grafana:3000/api/" + path,
                                 headers={"Authorization": "Basic " + token, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=3) as reply:
        raw = reply.read(1048576)
    for marker in (b"DO_NOT_EXPORT_THIS", b"billing.internal", b"ksip:managed", b"/authenticated",
                   b"ksip_service", b"routing_group", b"username =", b"Bearer "):
        assert marker not in raw
    return json.loads(raw)


def eventually(action):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            result = action()
            if result:
                return result
        except OSError:
            pass
        time.sleep(.5)
    raise AssertionError("live trace check did not converge")


def verify(frames, batches, observations, continuation):
    token = base64.b64encode(("admin:" + os.environ.pop("KSIP_GRAFANA_PASSWORD")).encode()).decode()
    eventually(lambda: query("health", token)["database"] == "ok")
    groups = Counter(cid for cid, _, _, _ in observations)
    assert len(groups) == 3 + int(continuation)
    assert len(frames) == sum(groups.values())
    with socket.socket(type=socket.SOCK_DGRAM) as relay:
        for frame in frames:
            assert relay.sendto(frame, ("172.29.197.21", 9060)) == len(frame)
    expected = {}
    for body in batches:
        for resource in json.loads(body)["resourceSpans"]:
            for scope in resource["scopeSpans"]:
                for span in scope["spans"]:
                    expected.setdefault(span["traceId"], Counter())[span["name"]] += 1
        req = urllib.request.Request("http://collector:4318/v1/traces", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as response:
            assert response.status == 200
            assert not json.load(response).get("partialSuccess", {}).get("rejectedSpans")
    service_calls = direct_calls = resumes = 0
    for trace, names in expected.items():
        if not any(key.startswith(("ksip.wasi.", "ksip.service.", "ksip.defer.")) for key in names):
            continue
        def indexed():
            data = query("datasources/proxy/uid/ksip-tempo/api/traces/" + trace, token)
            spans = [s for group in data.get("batches", data.get("resourceSpans", []))
                     for scope in group["scopeSpans"] for s in scope["spans"]]
            if Counter(s["name"] for s in spans) == names:
                return spans
        spans = eventually(indexed)
        assert names["sip.ingress"] and names["sip.egress"]
        operations = []
        for span in spans:
            if span["name"].startswith(("ksip.service.", "ksip.wasi.", "ksip.defer.")):
                attrs = {a["key"]: a["value"]["stringValue"] for a in span["attributes"]}
                assert attrs["ksip.generation"] == "1" and int(attrs["ksip.transaction_id"]) > 0
                operations.append(attrs["ksip.transaction_id"])
        assert len(set(operations)) == 1
        if names["ksip.service.sql"]:
            assert names["ksip.service.http"] == names["ksip.service.sql"] == names["ksip.service.redis"] == 1
            service_calls += 1
        direct_calls += names["ksip.wasi.http"]
        resumes += names["ksip.defer.operation"]
    assert (direct_calls, service_calls) == (1, 2), (direct_calls, service_calls)
    if continuation:
        assert resumes == 1
    print("PASS external operation and SIP traces matched in Grafana via Tempo")
    for cid, count in groups.items():
        print("CHECK call", cid, count)
