"""Operator-only synthetic signer; private key exists only in its own volume."""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

root = Path('/deploy')
cases = {
    'no-fallback': (1, 2, 'failure.wasm', False),
    'deny': (2, 3, 'deny.wasm', True),
    'fallback': (3, 4, 'failure.wasm', True),
    'post-swap': (4, 5, 'deny.wasm', True),
}
if len(sys.argv) != 2 or sys.argv[1] not in cases:
    raise SystemExit('invalid signer mode')
expected, generation, component, approve = cases[sys.argv[1]]
digest = hashlib.sha256((root / component).read_bytes()).hexdigest()
config = hashlib.sha256(b'{"domain":"sip.lab.invalid"}').hexdigest()
manifest = (f'expected = {expected}\ngeneration = {generation}\ncomponent = "{component}"\n'
            f'sha256 = "{digest}"\nconfig_digest = "{config}"\nstate_schema = 1\n'
            'world = "ksip:routing/router@0.1.0"\n')
if approve:
    bootstrap = hashlib.sha256((root / 'router.wasm').read_bytes()).hexdigest()
    manifest += f'fallback_sha256 = "{bootstrap}"\n'
tmp = root / 'candidate.next'
tmp.write_bytes(manifest.encode())
tmp.chmod(0o644)
sig = root / 'candidate.next.sig'
subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', '/keys/signing.key',
                '-in', str(tmp), '-out', str(sig)], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if sig.stat().st_size != 64:
    raise RuntimeError('unexpected signature length')
sig.chmod(0o644)
os.replace(sig, root / 'candidate.toml.sig')
os.replace(tmp, root / 'candidate.toml')
print(f'prepared {sys.argv[1]} generation {generation}', flush=True)
