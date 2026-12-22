"""Sign one candidate inside an unnetworked operator container."""
import hashlib
import os
import subprocess
from pathlib import Path
root = Path('/deploy')
component = 'router.wasm' if os.environ.get('LAB_MODE') == 'revoke' else 'deny.wasm'
component_hash = hashlib.sha256((root / component).read_bytes()).hexdigest()
config_hash = hashlib.sha256(b'{"domain":"sip.lab.invalid"}').hexdigest()
manifest = (f'expected = 1\ngeneration = 2\ncomponent = "{component}"\n'
            f'sha256 = "{component_hash}"\nconfig_digest = "{config_hash}"\n'
            'state_schema = 1\nworld = "ksip:routing/router@0.1.0"\n'
            'service_profile = "route-lookups-v1"\n').encode('ascii')
manifest_file = root / 'candidate.next'
signature_file = root / 'candidate.next.sig'
manifest_file.write_bytes(manifest)
subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', '/keys/signing.key', '-in', str(manifest_file), '-out', str(signature_file)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if signature_file.stat().st_size != 64:
    raise RuntimeError('invalid signature size')
manifest_file.chmod(0o644); signature_file.chmod(0o644)
os.replace(signature_file, root / 'candidate.toml.sig')
os.replace(manifest_file, root / 'candidate.toml')
