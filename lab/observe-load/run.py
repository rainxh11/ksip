#!/usr/bin/env python3
"""Isolated process benchmark; execute inside the pinned SIPp lab image."""
import argparse
from collections import Counter
import csv
import json
import math
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import threading
import time
import urllib.request

LAB = Path('/lab')
OUT = LAB / 'out'
OUT.mkdir(exist_ok=True)
METRICS = 'http://127.0.0.1:19400/metrics'

def metrics():
    with urllib.request.urlopen(METRICS, timeout=2) as response:
        return {k.removeprefix('ksip_hep_'): int(v) for k, v in
                (line.split() for line in response.read().decode().splitlines())}

def settings(mode, capture_id=1001):
    base = 'metrics="127.0.0.1:19400"\n'
    if mode == 'disabled':
        return base
    return (base + '[hep]\ntransport="tcp"\ndestination="127.0.0.1:19061"\n'
            f'capture_id={capture_id}\nsample_basis_points={1000 if mode == "sample" else 10000}\n'
            'queue_capacity=64\nqueue_max_bytes=131072\nmax_queue_age_ms=100\ntimeout_ms=100\n')

class Sink:
    def __init__(self, mode):
        self.mode = mode
        self.stop = threading.Event()
        self.frames = 0
        self.ids = {}
        self.calls = Counter()
        self.missing_call_id = 0
        self.errors = []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.ready = threading.Event()
    def run(self):
        try:
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(('127.0.0.1', 19061))
                listener.listen(16)
                listener.settimeout(.2)
                self.ready.set()
                while not self.stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with conn:
                        conn.settimeout(.2)
                        if self.mode == 'slow':
                            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                            while not self.stop.wait(.2):
                                pass
                            continue
                        buf = b''
                        while not self.stop.is_set():
                            try:
                                part = conn.recv(65536)
                            except TimeoutError:
                                continue
                            if not part:
                                break
                            buf += part
                            while len(buf) >= 6:
                                assert buf[:4] == b'HEP3'
                                n = int.from_bytes(buf[4:6], 'big')
                                assert n >= 6
                                if len(buf) < n:
                                    break
                                frame, buf = buf[:n], buf[n:]
                                pos, cid = 6, None
                                while pos < n:
                                    vendor, kind, size = struct.unpack_from('!HHH', frame, pos)
                                    assert size > 6 and pos + size <= n
                                    if vendor == 0 and kind == 12:
                                        cid = int.from_bytes(frame[pos+6:pos+size], 'big')
                                    if vendor == 0 and kind == 15:
                                        payload = frame[pos+6:pos+size]
                                        call_ids = [line.split(b':', 1)[1].strip() for line in payload.split(b'\r\n')
                                                    if line.lower().startswith(b'call-id:')]
                                        if len(call_ids) == 1:
                                            self.calls[call_ids[0]] += 1
                                        else:
                                            self.missing_call_id += 1
                                    pos += size
                                assert pos == n and cid is not None
                                self.frames += 1
                                self.ids[cid] = self.ids.get(cid, 0) + 1
        except Exception as error:
            self.errors.append(repr(error))
            self.ready.set()
    def start(self):
        self.thread.start()
        assert self.ready.wait(3) and not self.errors, self.errors
    def close(self):
        self.stop.set()
        self.thread.join(3)

def wait_metrics():
    for _ in range(100):
        try:
            return metrics()
        except OSError:
            time.sleep(.05)
    raise RuntimeError('metrics did not start')

def cpu_rss(pid):
    stat = Path(f'/proc/{pid}/stat').read_text().split()
    rss = int(Path(f'/proc/{pid}/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
    return (int(stat[13]) + int(stat[14])) / os.sysconf('SC_CLK_TCK'), rss

def reload(server, cfg, mode, cid):
    expected = metrics()['reloads'] + 1
    cfg.write_text(settings(mode, cid))
    server.send_signal(signal.SIGUSR2)
    for _ in range(100):
        if metrics()['reloads'] >= expected:
            return
        time.sleep(.02)
    raise RuntimeError('reload timed out')

def execute(mode, repeat, calls, rate, binary, recovery, label, warmup):
    prefix = OUT / f'{label}{mode}-{repeat}'
    cfg = OUT / 'observe.toml'
    cfg.write_text(settings(mode))
    sink = Sink('slow' if mode == 'slow' else 'healthy') if mode != 'outage' and mode != 'disabled' else None
    if sink:
        sink.start()
    with (prefix.with_suffix('.server.log')).open('w') as serverlog, (prefix.with_suffix('.uas.log')).open('w') as uaslog:
        server = subprocess.Popen([binary, '--config', '/config/server.toml'], env=dict(os.environ, KSIP_OBSERVABILITY=str(cfg), NO_COLOR='1'), stdout=serverlog, stderr=subprocess.STDOUT)
        uas = subprocess.Popen(['sipp', '-i', '127.0.0.2', '-p', '5060', '-sf', '/lab/uas.xml', '-nostdin'], stdout=uaslog, stderr=subprocess.STDOUT)
        try:
            wait_metrics()
            time.sleep(1)
            warmup_command = ['sipp', '127.0.0.1:5060', '-i', '127.0.0.3', '-p', '5061',
                              '-sf', '/lab/uac.xml', '-m', str(warmup), '-r', str(rate),
                              '-nostdin', '-timeout', f'{warmup // rate + 30}s', '-timeout_error']
            if warmup:
                with (prefix.with_suffix('.warmup.log')).open('w') as log:
                    warm = subprocess.run(warmup_command, stdout=log, stderr=subprocess.STDOUT)
                if warm.returncode:
                    raise RuntimeError(f'warmup failed: {warm.returncode}')
                time.sleep(1)
            baseline = metrics()
            if sink:
                sink.frames = 0
                sink.ids.clear()
                sink.calls.clear()
                sink.missing_call_id = 0
            start_cpu, _ = cpu_rss(server.pid)
            started = time.monotonic()
            command = ['sipp', '127.0.0.1:5060', '-i', '127.0.0.3', '-p', '5061', '-sf', '/lab/uac.xml', '-m', str(calls), '-r', str(rate), '-nostdin', '-timeout', f'{calls // rate + 30}s', '-timeout_error', '-trace_stat', '-trace_rtt', '-stf', str(prefix) + '.csv', '-rtt_freq', '1']
            with (prefix.with_suffix('.uac.log')).open('w') as log:
                uac = subprocess.Popen(command, cwd=OUT, stdout=log, stderr=subprocess.STDOUT)
                maxrss = 0
                samples = []
                reload_ids = [1002, 1001, 1002] if mode == 'healthy' else []
                while uac.poll() is None:
                    cpu, rss = cpu_rss(server.pid)
                    maxrss = max(maxrss, rss)
                    samples.append(metrics())
                    if reload_ids and time.monotonic() - started >= (4-len(reload_ids)) * (calls/rate)/4:
                        reload(server, cfg, 'healthy', reload_ids.pop(0))
                    time.sleep(.5)
                rc = uac.returncode
            duration = time.monotonic() - started
            end_cpu, _ = cpu_rss(server.pid)
            time.sleep(1)
            before = metrics()
            measured = {k: v - baseline[k] for k, v in before.items()}
            # Current gauges are not cumulative counters.
            for key in ('retained', 'bytes'):
                measured[key] = before[key]
            call_histogram = dict(Counter(sink.calls.values())) if sink else {}
            missing_call_id = sink.missing_call_id if sink else 0
            captured_calls = len(sink.calls) if sink else 0
            measured_frames = sink.frames if sink else 0
            measured_ids = dict(sink.ids) if sink else {}
            recovery_result = None
            if recovery and mode in ('outage', 'slow'):
                if sink:
                    sink.close()
                sink = Sink('healthy')
                sink.start()
                # Exporter backoff is bounded; let its longest retry interval pass.
                time.sleep(12)
                with (prefix.with_suffix('.recovery.log')).open('w') as log:
                    probe = subprocess.run(['sipp', '127.0.0.1:5060', '-i', '127.0.0.3', '-p', '5061',
                                            '-sf', '/lab/uac.xml', '-m', '20', '-r', '4', '-nostdin',
                                            '-timeout', '30s', '-timeout_error'], stdout=log, stderr=subprocess.STDOUT)
                time.sleep(1)
                recovered = metrics()
                recovery_result = dict(exit_code=probe.returncode, frames=sink.frames,
                                       sent_delta=recovered['sent']-before['sent'], metrics=recovered)
                if probe.returncode or sink.frames == 0 or recovered['sent'] <= before['sent']:
                    rc = 1
            rtt_path = OUT / f'uac_{uac.pid}_rtt.csv'
            values = []
            if rtt_path.exists():
                with rtt_path.open() as f:
                    values = sorted(float(row['response_time_ms']) for row in csv.DictReader(f, delimiter=';'))
                rtt_path.rename(prefix.with_suffix('.rtt.csv'))
            percentiles = {f'p{p}': values[max(0, math.ceil(len(values)*p/100)-1)] for p in (50, 95, 99)} if values else {}
            final = metrics()
            summary = dict(mode=mode, repeat=repeat, command=command, exit_code=rc,
                           seconds=round(duration, 3), cpu_seconds=round(end_cpu-start_cpu, 3),
                           mean_cpu_percent=round(100*(end_cpu-start_cpu)/duration, 2),
                           warmup_calls=warmup, warmup_command=warmup_command if warmup else None,
                           measured_metrics=measured,
                           captured_calls=captured_calls, call_frame_histogram=call_histogram,
                           missing_call_id=missing_call_id,
                           measured_receiver_frames=measured_frames, measured_receiver_ids=measured_ids,
                           peak_rss_bytes=maxrss, peak_queue_bytes=max((s['bytes'] for s in samples), default=0),
                           rtt_count=len(values), invite_response_ms=percentiles,
                           recovery=recovery_result,
                           metrics_before_reload=before, metrics_final=final,
                           receiver_frames=sink.frames if sink else 0,
                           receiver_ids=sink.ids if sink else {}, receiver_errors=sink.errors if sink else [])
            prefix.with_suffix('.json').write_text(json.dumps(summary, indent=2))
            print(json.dumps(summary), flush=True)
        finally:
            for proc in (uas, server):
                proc.terminate()
            for proc in (uas, server):
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
            if sink:
                sink.close()
    return rc

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', default='/binary/ksip')
    parser.add_argument('--calls', type=int, default=650)
    parser.add_argument('--rate', type=int, default=10)
    parser.add_argument('--repeats', type=int, default=2)
    parser.add_argument('--recovery', action='store_true')
    parser.add_argument('--warmup', type=int, default=0, help='Unmeasured calls before each trial')
    parser.add_argument('--label', default='', help='Prefix for result filenames')
    parser.add_argument('--modes', nargs='+', default=['disabled', 'healthy', 'sample', 'slow', 'outage'])
    args = parser.parse_args()
    failed = False
    for mode in args.modes:
        for repeat in range(1, args.repeats + 1):
            failed |= execute(mode, repeat, args.calls, args.rate, args.binary, args.recovery, args.label, args.warmup) != 0
    raise SystemExit(int(failed))

if __name__ == '__main__':
    main()
