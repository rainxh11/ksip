"""Lifecycle-lab manifest format; private signer key stays outside KSIP."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

deploy = Path('/deploy')
out = Path('/artifacts')
mode = sys.argv[1]
cases = {'v2': (1, 2, 'deny.wasm'), 'invalid': (2, 3, 'invalid.wasm'),
         'rollback': (2, 3, 'proxy.wasm')}
if mode not in cases:
    raise SystemExit('expected v2, invalid or rollback')
expected, generation, component = cases[mode]
digest = hashlib.sha256((deploy / component).read_bytes()).hexdigest()
config = hashlib.sha256(b'{"domain":"sip.lab.invalid"}').hexdigest()
manifest = (f'expected = {expected}\ngeneration = {generation}\ncomponent = "{component}"\n'
            f'sha256 = "{digest}"\nconfig_digest = "{config}"\nstate_schema = 1\n'
            'world = "ksip:routing/router@0.1.0"\n').encode()
temporary = deploy / 'candidate.next'
temporary.write_bytes(manifest)
temporary.chmod(0o644)
next_signature = deploy / 'candidate.next.sig'
subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', '/keys/signing.key',
                '-in', str(temporary), '-out', str(next_signature)], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
assert next_signature.stat().st_size == 64, 'unexpected signature length'
next_signature.chmod(0o644)
os.replace(next_signature, deploy / 'candidate.toml.sig')
os.replace(temporary, deploy / 'candidate.toml')
metadata = {'mode': mode, 'expected_generation': expected, 'candidate_generation': generation,
            'component': component, 'component_sha256': digest,
            'manifest_sha256': hashlib.sha256(manifest).hexdigest(), 'signed': True}
out.mkdir(parents=True, exist_ok=True)
(out / f'candidate-{mode}.toml').write_bytes(manifest)
next_metadata = out / f'candidate-{mode}.next'
next_metadata.write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
next_metadata.chmod(0o644)
os.replace(next_metadata, out / f'candidate-{mode}.json')
print(json.dumps(metadata), flush=True)
