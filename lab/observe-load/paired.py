"""Matched release comparison. Run with no external network as described in README."""
import csv
import json
import math
import os
import re
import subprocess
import sys

import run
from run import execute

GROUP = os.environ.get("GROUP")
OUT = run.OUT
if GROUP:
    assert GROUP in ("control", "disabled", "healthy")
    run.OUT = OUT = OUT / GROUP
    OUT.mkdir(exist_ok=True)


def measure(name, repeat, rate=10):
    control = name == "control"
    mode = "disabled" if control else name
    binary = "/binary/control" if control else "/binary/candidate"
    label = f"pair-{rate}-" + ("control-" if control else "")
    if "--report" not in sys.argv:
        rc = execute(mode, repeat, 70 * rate, rate, binary, False, label, 5 * rate)
        if rc and rate == 10:
            raise RuntimeError(f"SIPp failed for {name} at {rate} CPS")
    path = OUT / f"{label}{mode}-{repeat}.json"
    d = json.loads(path.read_text())
    if rate > 10 and d["exit_code"]:
        log = path.with_suffix(".uac.log").read_text()
        passed, failed = [int(re.findall(r"^\s*" + label + r"\s*\|\s*\d+\s*\|\s*(\d+)", log, re.M)[-1])
                          for label in ("Successful call", "Failed call")]
        assert passed + failed == 70 * rate and failed > 0 and "503 Service Unavailable" in log
        m = d["measured_metrics"]
        assert m["retained"] == m["bytes"] == 0 and not d["receiver_errors"]
        assert m["attempted"] == sum(m[k] for k in ("filtered","invalid","oversize","quota","busy","admitted"))
        assert m["admitted"] == sum(m[k] for k in ("sent","expired","unavailable","uncertain","revoked"))
        print("OVERLOAD", name, repeat, rate, passed, failed, d["invite_response_ms"],
              d["mean_cpu_percent"], round(d["peak_rss_bytes"]/2**20, 2), m["sent"],
              d["measured_receiver_frames"], "drops", m["attempted"]-m["sent"], flush=True)
        return []
    with path.with_suffix(".rtt.csv").open() as stream:
        rows = [(float(r["Date_ms"]), float(r["response_time_ms"]))
                for r in csv.DictReader(stream, delimiter=";")]
    assert min(t for t, _ in rows) < 5000 and max(t for t, _ in rows) > 65000
    steady = sorted(ms for t, ms in rows if 5000 <= t < 65000)
    assert abs(len(steady) - rate * 60) <= rate, len(steady)
    m = d["measured_metrics"]
    assert m["retained"] == m["bytes"] == 0
    if name == "healthy":
        assert m["sent"] == m["attempted"] == d["measured_receiver_frames"] == 770 * rate
    print(name, repeat, rate, len(steady), [steady[math.ceil(len(steady)*p/100)-1]
          for p in (50, 95, 99)], d["mean_cpu_percent"], round(d["peak_rss_bytes"]/2**20, 2),
          m["sent"], m.get("hook_ns"), m.get("wire_bytes"), m.get("queue_delay_ns"), flush=True)
    return steady


if __name__ == "__main__":
    groups = ("control", "disabled", "healthy")
    if GROUP:
        for rate, repeats in ((10, 4), (50, 2)):
            for trial in range(1, repeats+1):
                measure(GROUP, trial, rate)
        sys.exit(0)
    for rate in (10,):
        results = {name: [] for name in groups}
        for trial, order in enumerate((groups, groups[::-1]), 1):
            for group in order:
                results[group].extend(measure(group, trial, rate))
        subprocess.run([sys.executable, "/lab/verify.py", f"pair-{rate}-*"], check=True)
        p95 = [sorted(v)[math.ceil(.95 * len(v))-1] for v in results.values()]
        print("pooled p95", rate, p95, "disabled within 5%", p95[1] <= 1.05*p95[0],
              "enabled within 10%", p95[2] <= 1.1*p95[1], flush=True)
