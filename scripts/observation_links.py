"""Generate bounded operator links. Read the sensitive SIP Call-ID from stdin."""
import argparse
import json
import re
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit


def origin(value):
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or
            not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", parts.netloc)
            or parts.path or parts.query or parts.fragment or not (parts.port or 443)):
        raise ValueError("expected HTTPS origin without credentials or path")
    return value


def links(directory, node, call_id, homer, grafana, seconds=120):
    if not 1 <= seconds <= 300:
        raise ValueError("lookback must be between 1 and 300 seconds")
    now = time.time_ns() // 1_000_000
    start = now - seconds * 1000
    request = dict(node_id=node, call_id=call_id, from_ms=start, to_ms=now)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(1)
        client.connect(str(Path(directory) / "observe.sock"))
        client.sendall(json.dumps(request).encode())
        client.shutdown(socket.SHUT_WR)
        traces = json.loads(client.makefile("rb").read(1024))
    if not traces:
        raise PermissionError("no authorized recent match")
    result = [origin(homer) + "/?" + urlencode({"call_id": call_id, "from": start, "to": now}) + "#dashboard"]
    for trace in traces:
        if not re.fullmatch(r"[a-f0-9]{32}", trace):
            raise ValueError("invalid trace identifier")
        panes = {"ksip": {"datasource": "ksip-tempo", "queries": [
            {"refId": "A", "queryType": "traceql", "query": trace,
             "datasource": {"type": "tempo", "uid": "ksip-tempo"}}],
            "range": {"from": str(start), "to": str(now)}}}
        result.append(origin(grafana) + "/explore?" + urlencode(
            {"schemaVersion": 1, "panes": json.dumps(panes, separators=(",", ":"))}))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("directory", "node", "homer", "grafana"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()
    try:
        for url in links(args.directory, args.node, sys.stdin.readline(257).strip(),
                         args.homer, args.grafana, args.seconds):
            print(url)
    except (OSError, ValueError):
        sys.exit("Lookup unavailable or denied")
