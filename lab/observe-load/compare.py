"""Read all concurrent groups and report pooled, equal-duration nominal windows."""
import csv
import json
import math
from pathlib import Path
from statistics import mean

root = Path("/lab/out")
profiles = ("control", "disabled", "healthy")


def quantile(values, p):
    return sorted(values)[math.ceil(len(values)*p/100)-1]


p95, cps = {}, {}
for profile in profiles:
    folder = root / profile
    runs = sorted(folder.glob("pair-10-*.json"))
    assert len(runs) == 4, profile
    total, cpu, rss, trials = [], [], [], []
    for path in runs:
        data = json.loads(path.read_text())
        assert data["exit_code"] == 0 and data["warmup_calls"] == 50 and data["rtt_count"] == 700
        with path.with_suffix(".rtt.csv").open() as f:
            rtts = [float(row["response_time_ms"]) for row in csv.DictReader(f, delimiter=";")
                    if 5000 <= float(row["Date_ms"]) < 65000]
        assert 590 <= len(rtts) <= 610
        total.extend(rtts)
        trials.append(quantile(rtts, 95))
        cpu.append(data["mean_cpu_percent"])
        rss.append(data["peak_rss_bytes"] / (1024**2))
        m = data["measured_metrics"]
        if profile == "healthy":
            assert data["measured_receiver_frames"] == m["sent"] == m["attempted"] == 7700
            print(path.name, "hook us", round(m["hook_ns"]/m["attempted"]/1000, 2),
                  "queue us", round(m["queue_delay_ns"]/m["dequeued"]/1000, 2),
                  "wire B/s", round(m["wire_bytes"]/data["seconds"]))
    p95[profile] = quantile(total, 95)
    cps[profile] = len(total)/(60 * len(runs))
    print(profile, "CPS", round(cps[profile], 3), "p95 trials", trials, "pooled p50/p95/p99",
          [quantile(total, p) for p in (50, 95, 99)], "mean CPU", round(mean(cpu), 2),
          "peak RSS", round(max(rss), 2))
    overload = sorted(folder.glob("pair-50-*.json"))
    assert len(overload) == 2
    for path in overload:
        d = json.loads(path.read_text())
        assert d["measured_metrics"]["retained"] == d["measured_metrics"]["bytes"] == 0
        print(path.name, "response RTT count", d["rtt_count"], "seconds", d["seconds"],
              "sampled peak bytes", d["peak_queue_bytes"])
print("Disabled p95 <=105% control", p95["disabled"] <= p95["control"] * 1.05)
print("Healthy p95 <=110% disabled", p95["healthy"] <= p95["disabled"] * 1.10)
print("Healthy throughput >=90% disabled", cps["healthy"] >= cps["disabled"] * .9)
