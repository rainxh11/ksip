"""Print comparable rows from completed runs. Raw outputs stay local."""
import csv
import json
import re
from pathlib import Path
from statistics import mean
import sys

from qualification import central_rate, qualifies


def mib(text):
    value, unit = re.fullmatch(r"([0-9.]+)([A-Za-z]+)", text.split()[0]).groups()
    return float(value) * {"B": 2**-20, "KiB": 2**-10, "MiB": 1, "GiB": 1024}[unit]


root = Path(__file__).resolve().parent.parent / "results" / "capacity"
runs = sys.argv[1:] or sorted(p.name for p in root.iterdir() if p.is_dir())
print("run target rate scheduled created caller sink clean steady_cps wall_cps requests_per_sec p95_ms peak_MiB mean_CPU_pct samples")
for run in runs:
    if not re.fullmatch("[A-Za-z0-9_-]+", run):
        raise ValueError("invalid run")
    paths = list((root / run).glob("*/result.json"))
    if not paths:
        raise ValueError(f"no completed trials in {run}")
    for path in sorted(paths, key=lambda p: (int(p.parent.name.split("-")[1]), p.parent.name)):
        row = json.loads(path.read_text())
        samples = [json.loads(line) for line in path.with_name("stats.jsonl").read_text(encoding="utf-8-sig").splitlines()]
        peak = max(mib(s["MemUsage"]) for s in samples)
        cpu = mean(float(s["CPUPerc"].rstrip("%")) for s in samples)
        with path.with_name("uac.csv").open() as stream:
            rows = list(csv.DictReader(stream, delimiter=";"))
        caller = rows[-1]
        with path.with_name("sink.csv").open() as stream:
            sink_rows = list(csv.DictReader(stream, delimiter=";"))
        steady = central_rate(rows)
        clean = qualifies(row, caller, sink_rows[-1] if sink_rows else None, steady)
        if clean != row["clean"]:
            raise ValueError(f"recorded result disagrees with SIPp statistics: {path}")
        created = int(caller["OutgoingCall(C)"])
        assert row["ok"] + row["failed"] <= created <= row["calls"]
        print(run, path.parent.name.split("-")[0], row["rate"], row["calls"], created, row["ok"],
              row["sink"], "yes" if clean else "no", steady, row["cps"],
              row["requests_per_second"] if clean else "-", row["p95"],
              round(peak, 2), round(cpu, 2), len(samples))
