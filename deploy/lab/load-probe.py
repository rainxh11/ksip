"""One bounded SIPp batch; invoked inside the isolated existing probe image."""
from datetime import datetime
import json
import math
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

OUT = Path('/output')
SOURCE = ('172.29.83.20', 5061)
KSIP = ('172.29.83.10', 5060)


def latency(trace, batch):
    """Measure the first INVITE to first matching 200 in the SIPp message trace."""
    requests, answers = {}, {}
    for block in re.split(r"(?m)^-{10,} ", trace)[1:]:
        lines = [line for line in block.splitlines() if line.strip()]
        if len(lines) < 3 or not re.search(r"(?im)^CSeq: 1 INVITE$", block):
            continue
        key = re.search(r"(?im)^Call-ID: (.+)$", block)
        if not key or not key[1].startswith("load-" + batch + "-"):
            raise ValueError("unexpected batch identifier")
        stamp = datetime.fromisoformat(lines[0].strip())
        if lines[1].startswith("UDP message sent") and lines[2].startswith("INVITE "):
            requests.setdefault(key[1], stamp)
        elif lines[1].startswith("UDP message received") and lines[2].startswith("SIP/2.0 200 "):
            answers.setdefault(key[1], stamp)
    if requests.keys() != answers.keys() or len(answers) != 60:
        raise ValueError(f"incomplete answer timings: {len(requests)} requests, {len(answers)} answers")
    samples = sorted((answers[k] - requests[k]).total_seconds() * 1000 for k in answers)
    if samples[0] < 0:
        raise ValueError("clock moved backwards during measurement")
    return {f"p{p}": round(samples[math.ceil(len(samples) * p / 100) - 1], 3)
            for p in (50, 95, 99)}


def health(batch):
    request = (f'OPTIONS sip:health@localhost SIP/2.0\r\n'
               f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-load-health-{batch};rport\r\n'
               f'From: <sip:caller@localhost>;tag=load-{batch}\r\n'
               f'To: <sip:health@localhost>\r\nCall-ID: load-health-{batch}@lab\r\n'
               'CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
    deadline = time.monotonic() + 30
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        sock.settimeout(.25)
        while time.monotonic() < deadline:
            sock.sendto(request, KSIP)
            try:
                if sock.recv(65535).startswith(b'SIP/2.0 200 '):
                    return
            except TimeoutError:
                pass
    raise RuntimeError('KSIP health did not respond within 30 seconds')


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ('1', '2', '3'):
        raise SystemExit('expected batch 1, 2 or 3')
    batch = sys.argv[1]
    health(batch)
    scenario = Path('/lab/answer.xml').read_text(encoding='utf-8')
    for method in ('answer', 'ack', 'bye'):
        old = f'z9hG4bK-{method}-[call_number]'
        if scenario.count(old) != 1:
            raise RuntimeError(f'unexpected scenario branch: {old}')
        scenario = scenario.replace(old, f'z9hG4bK-load-{batch}-{method}-[call_number]')
    if scenario.count('[call_id]') != 1:
        raise RuntimeError('unexpected scenario Call-ID')
    trace = OUT / f'messages-{batch}.log'
    scenario_path = OUT / f'load-scenario-{batch}.xml'
    scenario_path.write_text(scenario, encoding='utf-8')
    cmd = ['sipp', '172.29.83.10:5060', '-i', SOURCE[0], '-p', str(SOURCE[1]),
           '-sf', str(scenario_path), '-m', '60', '-r', '1', '-timeout', '85s',
           '-timeout_error', '-nostdin', '-cid_str', f'load-{batch}-%u-%p@%s',
           '-trace_msg', '-message_file', str(trace)]
    start = time.monotonic()
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=95)
        output, code = result.stdout, result.returncode
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b'')
        if isinstance(output, bytes):
            output = output.decode('utf-8', errors='replace')
        code = 124
    elapsed = time.monotonic() - start
    (OUT / f'sipp-{batch}.log').write_text(output, encoding='utf-8')
    counts = {}
    for name, label in (('completed', 'Successful'), ('failed', 'Failed')):
        match = re.search(rf'{label} call\s*\|\s*\d+\s*\|\s*(\d+)\b', output)
        counts[name] = int(match.group(1)) if match else None
    summary = {'batch': int(batch), 'requested': 60, 'rate_per_second': 1,
               'elapsed_seconds': round(elapsed, 3), 'exit_code': code, **counts,
               'answer_ms': latency(trace.read_text(), batch) if code == 0 else None}
    (OUT / f'batch-{batch}.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary), flush=True)
    if code != 0 or counts != {'completed': 60, 'failed': 0}:
        raise SystemExit('SIPp batch did not complete all 60 calls successfully')


if __name__ == '__main__':
    main()
