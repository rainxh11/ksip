"""Synthetic typed signed reload process test; run only in a networkless Docker container."""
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
BINARY = '/cache/target/debug/ksip'
WORLD = 'ksip:scoped/scoped-router@0.2.0'
GRANTS = '[scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true\n'

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    return s

def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)

def wait_for(log, text, count, process):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if log.read_text().count(text) >= count: return
        if process.poll() is not None: raise AssertionError('server exited unexpectedly')
        time.sleep(.05)
    raise AssertionError('missing expected reload event: ' + text)

def invite(ingress, upstream, port, callid):
    peer = ingress.getsockname()[1]
    msg = (f'INVITE sip:100@source.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{peer};branch=z9hG4bK-{callid}\r\nFrom: <sip:200@source.invalid>;tag=a\r\nTo: <sip:100@source.invalid>\r\nCall-ID: {callid}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:200@127.0.0.1:{peer}>\r\nContent-Length: 0\r\n\r\n').encode()
    ingress.sendto(msg, ('127.0.0.1', port))
    end = time.monotonic() + 6
    while time.monotonic() < end:
        ready, _, _ = select.select([upstream], [], [], .1)
        if ready:
            data, _ = upstream.recvfrom(65535)
            if f'Call-ID: {callid}\r\n'.encode() in data: return msg, data
    raise AssertionError('missing upstream INVITE ' + callid)

def sign_candidate(root, key, *, expected, generation, artifact, world=WORLD, grants=GRANTS, extra=''):
    data = (root / artifact).read_bytes()
    config_digest = hashlib.sha256(b'{"domain":"source.invalid"}').hexdigest()
    text = (f'expected={expected}\ngeneration={generation}\ncomponent="{artifact}"\n'
            f'sha256="{hashlib.sha256(data).hexdigest()}"\nconfig_digest="{config_digest}"\n'
            f'state_schema=1\nworld="{world}"\n{extra}{grants}')
    manifest = root / 'candidate.next'; manifest.write_text(text)
    sig = root / 'candidate.next.sig'
    run('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(manifest), '-out', str(sig))
    assert sig.stat().st_size == 64
    os.replace(sig, root / 'candidate.toml.sig')
    os.replace(manifest, root / 'candidate.toml')

with tempfile.TemporaryDirectory(prefix='ksip-typed-signed-') as temp, udp() as ingress, udp() as upstream:
    root = Path(temp); key = root / 'test-only-key.pem'; pubder = root / 'test-only-pub.der'
    run('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(key))
    run('openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER', '-out', str(pubder))
    der = pubder.read_bytes(); assert len(der) == 44 and der[:12] == bytes.fromhex('302a300506032b6570032100')
    (root / 'signing.pub').write_bytes(der[-32:]); pubder.unlink()
    for source, name in [('valid.wasm', 'router.wasm'), ('reload-v2.wasm', 'v2.wasm'), ('incompatible.wasm', 'incompatible.wasm'), ('forbidden.wasm', 'forbidden.wasm'), ('legacy.wasm', 'legacy.wasm')]:
        shutil.copyfile(ART / source, root / name)
    reserve = udp(); port = reserve.getsockname()[1]; reserve.close()
    (root / 'server.toml').write_text(f'''[server]\nlisten="127.0.0.1:{port}"\nworkers=1\nqueue_capacity=8\n[routing]\ncomponent="router.wasm"\nprofile="scoped-v02"\nallow_edits=true\n[routing.scoped_grants]\nread_request_uri=true\nrewrite_request_uri=true\nappend_header=true\nrelay=true\n[application]\ndomain="source.invalid"\n[proxy]\nadvertised="127.0.0.1:{port}"\ntrusted_ingress="127.0.0.1:{ingress.getsockname()[1]}"\nupstream="127.0.0.1:{upstream.getsockname()[1]}"\ntarget_domain="target.invalid"\n[reload]\npublic_key="signing.pub"\nmanifest="candidate.toml"\nfallback_on_trap=false\n''')
    logpath = root / 'server.log'
    with logpath.open('w') as logfile:
        proc = subprocess.Popen([BINARY, '--config', str(root / 'server.toml')], stdout=logfile, stderr=logfile, env={**os.environ, 'NO_COLOR': '1', 'CONSOLE_LOG_SHOW_EXTRA_FIELDS': 'true'})
        try:
            wait_for(logpath, 'UDP listener started', 1, proc)
            old_request, first = invite(ingress, upstream, port, 'pinned-old')
            assert b'X-Policy-Trace: yes\r\n' in first
            sign_candidate(root, key, expected=1, generation=2, artifact='v2.wasm')
            os.kill(proc.pid, signal.SIGHUP)
            wait_for(logpath, 'Routing generation activated', 2, proc)
            _, second = invite(ingress, upstream, port, 'typed-new')
            assert b'X-Policy-Trace: v2\r\n' in second
            # Native retransmission remains on the original transaction, not a new guest decision.
            while select.select([ingress], [], [], 0)[0]: ingress.recvfrom(65535)
            ingress.sendto(old_request, ('127.0.0.1', port))
            deadline = time.monotonic() + 2
            saw_cached = False
            first_via = next(line for line in first.split(b"\r\n") if line.lower().startswith(b"via:"))
            while time.monotonic() < deadline:
                ready, _, _ = select.select([ingress, upstream], [], [], .05)
                for sock in ready:
                    data, _ = sock.recvfrom(65535)
                    if sock is ingress and data.startswith(b'SIP/2.0 100') and b'Call-ID: pinned-old\r\n' in data:
                        saw_cached = True
                    if sock is upstream and b'Call-ID: pinned-old\r\n' in data:
                        via = next(line for line in data.split(b"\r\n") if line.lower().startswith(b"via:"))
                        assert via == first_via and b'X-Policy-Trace: yes\r\n' in data and b'X-Policy-Trace: v2\r\n' not in data
                if saw_cached: break
            assert saw_cached, 'pinned transaction did not serve its cached provisional response'
            failures = [
                dict(world='ksip:routing/router@0.1.0'),
                dict(grants=GRANTS.replace('relay=true', 'relay=false')),
                dict(grants=GRANTS.replace('append_header=true\n', '')),
                dict(extra='fallback_sha256="' + '0' * 64 + '"\n'),
                dict(artifact='incompatible.wasm'),
                dict(artifact='forbidden.wasm'),
                dict(artifact='legacy.wasm'),
                dict(expected=1, generation=2),
                dict(expected=2, generation=1),
            ]
            rejected = logpath.read_text().count('Routing generation rejected')
            for index, override in enumerate(failures):
                args = dict(expected=2, generation=3, artifact='v2.wasm'); args.update(override)
                sign_candidate(root, key, **args)
                os.kill(proc.pid, signal.SIGHUP)
                rejected += 1; wait_for(logpath, 'Routing generation rejected', rejected, proc)
                _, result = invite(ingress, upstream, port, f'rejected-{index}')
                assert b'X-Policy-Trace: v2\r\n' in result, 'rejected candidate changed active generation'
            # Signed manifest and component bytes must remain exactly as verified.
            sign_candidate(root, key, expected=2, generation=3, artifact='v2.wasm')
            sigpath = root / 'candidate.toml.sig'
            badsig = bytearray(sigpath.read_bytes()); badsig[0] ^= 1; sigpath.write_bytes(badsig)
            os.kill(proc.pid, signal.SIGHUP)
            rejected += 1; wait_for(logpath, 'Routing generation rejected', rejected, proc)
            _, result = invite(ingress, upstream, port, 'bad-signature')
            assert b'X-Policy-Trace: v2\r\n' in result
            v2path = root / 'v2.wasm'; original = v2path.read_bytes()
            sign_candidate(root, key, expected=2, generation=3, artifact='v2.wasm')
            v2path.write_bytes(original + b'corruption')
            os.kill(proc.pid, signal.SIGHUP)
            rejected += 1; wait_for(logpath, 'Routing generation rejected', rejected, proc)
            v2path.write_bytes(original)
            _, result = invite(ingress, upstream, port, 'bad-digest')
            assert b'X-Policy-Trace: v2\r\n' in result
            # Explicitly signed rollback uses known-good bytes under a new generation.
            sign_candidate(root, key, expected=2, generation=3, artifact='router.wasm')
            os.kill(proc.pid, signal.SIGHUP)
            wait_for(logpath, 'Routing generation activated', 3, proc)
            _, result = invite(ingress, upstream, port, 'authorized-rollback')
            assert b'X-Policy-Trace: yes\r\n' in result, 'new generation did not restore known-good policy'
            assert proc.poll() is None
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)
print('PASS signed typed reload activation, pinned call, invalid world/grants/fallback/component/signature/digest and stale-sequence rejection, authorized rollback')
