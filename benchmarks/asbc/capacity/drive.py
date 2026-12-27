"""Single isolated SIPp run. Preserve failed offers as evidence."""
import csv
import json
import math
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

calls, rate = map(int, sys.argv[1:])
out = Path("/out")
peer = "172.30.197.10"
caller = "172.30.197.20"
with socket.socket(type=socket.SOCK_DGRAM) as probe:
    probe.bind((caller, 5061))
    probe.settimeout(.3)
    for i in range(100):
        probe.sendto((f"OPTIONS sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/UDP {caller}:5061;branch=z9hG4bK-p{i}\r\n"
                      f"From: <sip:a@localhost>;tag=ping\r\nTo: <sip:health@localhost>\r\nCall-ID: warm{i}@lab.invalid\r\n"
                      "CSeq: 1 OPTIONS\r\nMax-Forwards: 10\r\nContent-Length: 0\r\n\r\n").encode(), (peer,5060))
        try:
            assert probe.recv(4096).startswith(b"SIP/2.0 200")
            break
        except socket.timeout:
            pass
    else:
        raise RuntimeError("no proxy readiness response")
xml = Path("/scenario.xml").read_text().replace('<send retrans="500">', '<send retrans="500" start_rtd="true">', 1)
xml = xml.replace('rrs="true"', 'rrs="true" rtd="true"')
Path("/tmp/uac.xml").write_text(xml)
time.sleep(.5)
cmd = ["sipp",peer+":5060","-i",caller,"-p","5061","-sf","/tmp/uac.xml","-m",str(calls),
       "-r",str(rate),"-l",str(min(calls, 5000, max(200,rate*4))),"-timeout",f"{math.ceil(calls/rate)+12}s",
       "-timeout_error","-recv_timeout","3000","-max_retrans","2","-nostdin","-trace_stat","-fd","1",
       "-stf","/out/uac.csv","-trace_rtt","-rtt_freq","100"]
start = time.monotonic()
with (out/"caller.log").open("w") as stream:
    proc = subprocess.run(cmd, cwd="/tmp", stdout=stream, stderr=subprocess.STDOUT,
                          timeout=math.ceil(calls/rate)+20)
duration = time.monotonic()-start
log = (out/"caller.log").read_text()
def total(label):
    values = re.findall(r"^\s*"+label+r"\s*\|\s*\d+\s*\|\s*(\d+)", log, re.M)
    return int(values[-1]) if values else 0

ok, failed = total("Successful call"), total("Failed call")
if ok + failed == 0:
    raise RuntimeError("SIPp missing summary: "+log[:200])
rtts = []
for path in Path("/tmp").glob("uac_*_rtt.csv"):
    with path.open() as stream:
        rtts.extend(float(row["response_time_ms"]) for row in csv.DictReader(stream,delimiter=";"))
rtts.sort()
def pct(p):
    return rtts[math.ceil(len(rtts)*p/100)-1] if rtts else None

def stats(name):
    with (out/name).open() as stream:
        return list(csv.DictReader(stream, delimiter=";"))
# The statistics interval is one second. Wait until the UAS has accounted for all completions.
time.sleep(1.25)
sink = stats("sink.csv")
answered = int(sink[-1]["SuccessfulCall(C)"]) if sink else 0
rows = stats("uac.csv")
created = int(rows[-1]["OutgoingCall(C)"])
assert ok + failed <= created <= calls
window = rows[1:-2]
steady = None
if len(window) > 1:
    first, last = window[0], window[-1]
    elapsed = float(last["CurrentTime"].split()[-1]) - float(first["CurrentTime"].split()[-1])
    if elapsed > 0:
        steady = (int(last["SuccessfulCall(C)"]) - int(first["SuccessfulCall(C)"])) / elapsed
sink_failed = int(sink[-1]["FailedCall(C)"]) if sink else None
clean = (ok == calls == answered == len(rtts) and proc.returncode == 0
         and failed == sink_failed == 0)
result = dict(calls=calls,rate=rate,created=created,ok=ok,failed=failed,unresolved=calls-ok-failed,
              sink=answered,sink_failed=sink_failed,exit=proc.returncode,seconds=round(duration,3),
              cps=round(ok/duration,2),requests_per_second=round(3*answered/duration,2) if clean else None,
              steady_cps=round(steady,2) if steady is not None else None,
              sip_503_seen="503 Service Unavailable" in log, rtt_count=len(rtts),
              p50=pct(50),p95=pct(95),p99=pct(99),
              clean=clean)
(out/"result.json").write_text(json.dumps(result,indent=2))
print(json.dumps(result))
