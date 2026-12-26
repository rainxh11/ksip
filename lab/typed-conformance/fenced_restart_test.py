"""Trusted external checkpoint and real typed process restarts; loopback only."""
import fcntl
import hashlib
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import tempfile
import time

ART = Path('/work/artifacts/typed-conformance')
BIN = '/cache/target/debug/ksip'
WORLD = 'ksip:scoped/scoped-router@0.2.0'
GRANTS = '[scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true\n'

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); return s

def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)

def locked(root):
    file = (root / 'fence.toml.lock').open('rb')
    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return file

def fence(root, generation, artifact):
    digest = hashlib.sha256((root / artifact).read_bytes()).hexdigest()
    path = root / 'fence.next'
    with path.open('w') as f:
        f.write(f'generation={generation}\nsha256="{digest}"\n'); f.flush(); os.fsync(f.fileno())
    os.replace(path, root / 'fence.toml')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def publish(root, key, expected, generation, artifact):
    digest = hashlib.sha256((root / artifact).read_bytes()).hexdigest()
    config = hashlib.sha256(b'{"domain":"source.invalid"}').hexdigest()
    text = (f'expected={expected}\ngeneration={generation}\ncomponent="{artifact}"\nsha256="{digest}"\n'
            f'config_digest="{config}"\nstate_schema=1\nworld="{WORLD}"\n{GRANTS}')
    manifest = root / 'candidate.next'; manifest.write_text(text)
    sig = root / 'candidate.next.sig'
    run('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(manifest), '-out', str(sig))
    with locked(root):
        os.replace(sig, root / 'candidate.toml.sig'); os.replace(manifest, root / 'candidate.toml')
        fence(root, generation, artifact)

def wait(log, text, n, proc):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if log.exists() and log.read_text().count(text) >= n: return
        if proc.poll() is not None: raise AssertionError('server exited before ' + text)
        time.sleep(.05)
    raise AssertionError('missing log: ' + text)

def invite(ingress, upstream, port, callid, marker):
    peer = ingress.getsockname()[1]
    payload = (f'INVITE sip:100@source.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{peer};branch=z9hG4bK-{callid}\r\nFrom: <sip:200@source.invalid>;tag=a\r\nTo: <sip:100@source.invalid>\r\nCall-ID: {callid}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:200@127.0.0.1:{peer}>\r\nContent-Length: 0\r\n\r\n').encode()
    ingress.sendto(payload, ('127.0.0.1', port))
    end = time.monotonic() + 6
    while time.monotonic() < end:
        if select.select([upstream], [], [], .1)[0]:
            data, _ = upstream.recvfrom(65535)
            if f'Call-ID: {callid}\r\n'.encode() in data:
                assert f'X-Policy-Trace: {marker}\r\n'.encode() in data
                return
    raise AssertionError('missing forwarded INVITE')

def start(root, index):
    path = root / f'log-{index}.txt'; logfile = path.open('w')
    proc = subprocess.Popen([BIN, '--config', str(root / 'server.toml')], stdout=logfile, stderr=logfile, env={**os.environ, 'NO_COLOR': '1', 'CONSOLE_LOG_SHOW_EXTRA_FIELDS': 'true'})
    return proc, logfile, path

def stop(proc, logfile):
    proc.terminate()
    try: proc.wait(timeout=5)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)
    logfile.close()

def fail_before_bind(root, port, index):
    proc, logfile, _ = start(root, index)
    try:
        proc.wait(timeout=8); assert proc.returncode != 0, 'invalid fence started server'
    finally:
        if proc.poll() is None: stop(proc, logfile)
        else: logfile.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe: probe.bind(('127.0.0.1', port))

with tempfile.TemporaryDirectory(prefix='ksip-typed-fenced-') as tmp, udp() as ingress, udp() as upstream:
    root = Path(tmp); key = root / 'test-only-key.pem'; der = root / 'pub.der'
    run('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(key))
    run('openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER', '-out', str(der))
    public = der.read_bytes(); assert len(public) == 44 and public[:12] == bytes.fromhex('302a300506032b6570032100')
    (root / 'signing.pub').write_bytes(public[-32:]); der.unlink()
    shutil.copyfile(ART / 'valid.wasm', root / 'router.wasm'); shutil.copyfile(ART / 'reload-v2.wasm', root / 'v2.wasm')
    (root / 'fence.toml.lock').write_bytes(b'')
    with locked(root): fence(root, 1, 'router.wasm')
    reserved = udp(); port = reserved.getsockname()[1]; reserved.close()
    (root / 'server.toml').write_text(f'''[server]\nlisten="127.0.0.1:{port}"\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent="router.wasm"\nprofile="scoped-v02"\nallow_edits=true\n[routing.scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true\n[application]\ndomain="source.invalid"\n[proxy]\nadvertised="127.0.0.1:{port}"\ntrusted_ingress="127.0.0.1:{ingress.getsockname()[1]}"\nupstream="127.0.0.1:{upstream.getsockname()[1]}"\ntarget_domain="target.invalid"\n[reload]\npublic_key="signing.pub"\nmanifest="candidate.toml"\nfence="fence.toml"\n''')
    proc, logfile, log = start(root, 1)
    try:
        wait(log, 'UDP listener started', 1, proc); invite(ingress, upstream, port, 'before-reload', 'yes')
        publish(root, key, 1, 2, 'v2.wasm'); os.kill(proc.pid, signal.SIGHUP)
        wait(log, 'Routing generation activated', 2, proc); invite(ingress, upstream, port, 'after-reload', 'v2')
        os.kill(proc.pid, signal.SIGHUP); wait(log, 'Routing generation rejected', 1, proc)
        invite(ingress, upstream, port, 'stale-replay', 'v2')
        with locked(root):
            os.kill(proc.pid, signal.SIGHUP); wait(log, 'Routing generation rejected', 2, proc)
        invite(ingress, upstream, port, 'busy-lock', 'v2')
        with locked(root): (root / 'fence.toml').unlink()
        os.kill(proc.pid, signal.SIGHUP); wait(log, 'Routing generation rejected', 3, proc)
        invite(ingress, upstream, port, 'missing-fence', 'v2')
    finally: stop(proc, logfile)
    fail_before_bind(root, port, 'missing')
    with locked(root): fence(root, 2, 'v2.wasm')
    with locked(root): fail_before_bind(root, port, 'locked')
    proc, logfile, log = start(root, 2)
    try:
        wait(log, 'UDP listener started', 1, proc); invite(ingress, upstream, port, 'restart-v2', 'v2')
        # External trusted writer advances fence + signed v1 bytes, then process
        # stops before HUP: startup must reconcile forward to generation 3.
        publish(root, key, 2, 3, 'router.wasm')
    finally:
        # Simulate abrupt process loss after the durable checkpoint, before HUP.
        proc.kill(); proc.wait(timeout=5); logfile.close()
    proc, logfile, log = start(root, 3)
    try:
        wait(log, 'UDP listener started', 1, proc); invite(ingress, upstream, port, 'restart-v3', 'yes')
        os.kill(proc.pid, signal.SIGHUP); wait(log, 'Routing generation rejected', 1, proc)
        invite(ingress, upstream, port, 'replayed-v3', 'yes')
    finally: stop(proc, logfile)
    # A checkpoint that names generation 3 with invalid bytes fails closed before bind.
    with locked(root): (root / 'fence.toml').write_text('generation=3\nsha256="invalid"\n')
    fail_before_bind(root, port, 'invalid')
print('PASS externally fenced reload, process restart, crash reconciliation, replay rejection and fail-closed storage')
