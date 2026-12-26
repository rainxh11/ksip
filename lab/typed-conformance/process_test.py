"""Synthetic, loopback-only standalone typed routing checks. Run inside Docker."""
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path('/work')
ARTIFACTS = ROOT / 'artifacts/typed-conformance'
BINARY = Path('/cache/target/debug/ksip')

def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    return sock

def config(port, trusted, upstream, *, profile='', grants='', allow=True, extra=''):
    return f'''[server]
listen = "127.0.0.1:{port}"
workers = 1
queue_capacity = 8
[routing]
component = "router.wasm"
allow_edits = {str(allow).lower()}
{profile}
{grants}
[application]
domain = "source.invalid"
[proxy]
advertised = "127.0.0.1:{port}"
trusted_ingress = "127.0.0.1:{trusted}"
upstream = "127.0.0.1:{upstream}"
target_domain = "target.invalid"
{extra}
'''

def invoke(profile, artifact, grants='', allow=True, expect_forward=True):
    with tempfile.TemporaryDirectory(prefix='ksip-typed-process-') as temp, udp() as ingress, udp() as upstream:
        root = Path(temp)
        probe = udp(); port = probe.getsockname()[1]; probe.close()
        shutil.copyfile(ARTIFACTS / artifact, root / 'router.wasm')
        (root / 'server.toml').write_text(config(port, ingress.getsockname()[1], upstream.getsockname()[1], profile=profile, grants=grants, allow=allow))
        with (root / 'server.log').open('w+') as log:
            process = subprocess.Popen([str(BINARY), '--config', str(root / 'server.toml')], stdout=log, stderr=log, env={**os.environ, 'NO_COLOR': '1'})
            try:
                end = time.monotonic() + 15
                while time.monotonic() < end:
                    log.seek(0)
                    if 'UDP listener started' in log.read(): break
                    if process.poll() is not None: raise AssertionError('server exited before listener')
                    time.sleep(.05)
                else: raise AssertionError('server did not start')
                branch = 'z9hG4bK-typed-process'
                peer = ingress.getsockname()[1]
                msg = (f'INVITE sip:100@source.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{peer};branch={branch}\r\nFrom: <sip:200@source.invalid>;tag=a\r\nTo: <sip:100@source.invalid>\r\nCall-ID: typed-process\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:200@127.0.0.1:{peer}>\r\nX-Keep: keep\r\nContent-Length: 0\r\n\r\n').encode()
                ingress.sendto(msg, ('127.0.0.1', port))
                end = time.monotonic() + 4
                forwarded = None; final = False
                while time.monotonic() < end:
                    ready, _, _ = select.select([ingress, upstream], [], [], .1)
                    for sock in ready:
                        data, _ = sock.recvfrom(65535)
                        if sock is upstream: forwarded = data
                        elif data.startswith((b'SIP/2.0 500', b'SIP/2.0 503', b'SIP/2.0 403')): final = True
                    if forwarded is not None or (final and not expect_forward): break
                if expect_forward:
                    assert forwarded and forwarded.startswith(b'INVITE sip:100@target.invalid SIP/2.0\r\n'), 'expected typed forwarding'
                    assert b'X-Policy-Trace: ' in forwarded and b'X-Keep: keep\r\n' in forwarded, 'staged headers missing'
                    with udp() as untrusted:
                        untrusted.sendto(msg.replace(branch.encode(), b'z9hG4bK-untrusted'), ('127.0.0.1', port))
                        ready, _, _ = select.select([upstream], [], [], .4)
                        assert not ready, 'untrusted ingress relayed'
                else:
                    assert forwarded is None and final, 'denied grant did not fail closed'
            finally:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)

def reject_before_bind(profile, artifact, grants='', allow=True, extra=''):
    with tempfile.TemporaryDirectory(prefix='ksip-typed-reject-') as temp, udp() as ingress, udp() as upstream:
        root = Path(temp); free = udp(); port = free.getsockname()[1]; free.close()
        shutil.copyfile(ARTIFACTS / artifact, root / 'router.wasm')
        (root / 'server.toml').write_text(config(port, ingress.getsockname()[1], upstream.getsockname()[1], profile=profile, grants=grants, allow=allow, extra=extra))
        result = subprocess.run([str(BINARY), '--config', str(root / 'server.toml')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        assert result.returncode != 0, 'invalid profile unexpectedly started'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(('127.0.0.1', port))

profile = 'profile = "scoped-v02"'
grants = '[routing.scoped_grants]\nread_request_uri = true\nrewrite_request_uri = true\nappend_header = true\nrelay = true'
invoke(profile, 'valid.wasm', grants)
invoke(profile, 'valid.wasm', '', expect_forward=False)
invoke('', 'legacy.wasm')
reject_before_bind(profile, 'incompatible.wasm', grants)
reject_before_bind(profile, 'forbidden.wasm', grants)
reject_before_bind('', 'valid.wasm')
reject_before_bind(profile, 'legacy.wasm', grants)
reject_before_bind(profile, 'valid.wasm', grants, allow=False)
reject_before_bind('', 'legacy.wasm', grants)
reject_before_bind(profile, 'valid.wasm', grants, extra='[reload]\npublic_key="fake.pub"\nmanifest="fake.toml"\nfallback_on_trap=true')
reject_before_bind(profile, 'valid.wasm', '[routing.scoped_grants]\nunknown_capability = true')
print('PASS standalone scoped opt-in, default denial, legacy default, bad ABI/import/config before bind')
