"""Operator-only signer. Private key is never mounted in the KSIP container."""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

DEPLOY = Path('/deploy')
mode = sys.argv[1]
cases = {
    'v2': (1, 2, 'deny.wasm'),
    'unsigned': (2, 3, 'proxy.wasm'),
    'stale': (1, 2, 'proxy.wasm'),
    'rollback': (2, 3, 'proxy.wasm'),
}
if mode not in cases:
    raise SystemExit('invalid signer mode')
expected, generation, component = cases[mode]
digest = hashlib.sha256((DEPLOY / component).read_bytes()).hexdigest()
config = hashlib.sha256(b'{"domain":"sip.lab.invalid"}').hexdigest()
manifest = (f'expected = {expected}\ngeneration = {generation}\ncomponent = "{component}"\n'
            f'sha256 = "{digest}"\nconfig_digest = "{config}"\nstate_schema = 1\n'
            'world = "ksip:routing/router@0.1.0"\n').encode()
temporary = DEPLOY / 'candidate.next'
temporary.write_bytes(manifest)
temporary.chmod(0o644)
signature = DEPLOY / 'candidate.toml.sig'
if mode == 'unsigned':
    signature.unlink(missing_ok=True)
else:
    next_signature = DEPLOY / 'candidate.next.sig'
    subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', '/keys/signing.key',
                    '-in', str(temporary), '-out', str(next_signature)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if next_signature.stat().st_size != 64:
        raise RuntimeError('unexpected signature length')
    next_signature.chmod(0o644)
    os.replace(next_signature, signature)
os.replace(temporary, DEPLOY / 'candidate.toml')
print(f'prepared {mode} generation {generation}', flush=True)
