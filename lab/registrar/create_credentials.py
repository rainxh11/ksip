"""Generate short-lived, synthetic lab credentials into a disposable volume."""
import hashlib
import os
import secrets

from pathlib import Path

root = Path('/lab')
root.mkdir(parents=True, exist_ok=True)
# The server mounts this volume read-only. Its nested guest bind mount
# therefore needs an existing, regular file as a mount point.
(root / 'router.wasm').touch()
realm = 'sip.lab.invalid'
lines = []
for user in ('alice', 'bob'):
    password = secrets.token_hex(24)
    ha1 = hashlib.sha256(f'{user}:{realm}:{password}'.encode()).hexdigest()
    lines.append(f'{user}:{realm}:{ha1}\n')
    path = root / f'{user}.password'
    path.write_text(password, encoding='ascii')
    os.chmod(path, 0o444)
(root / 'users.ha1').write_text(''.join(lines), encoding='ascii')
os.chmod(root / 'users.ha1', 0o444)
config = Path('/suite/server.toml').read_text(encoding='utf-8')
assert 'nonce_ttl_seconds = 30' in config, 'unexpected test config'
(root / 'server.toml').write_text(config.replace('nonce_ttl_seconds = 30', 'nonce_ttl_seconds = 3'), encoding='utf-8')
os.chmod(root / 'server.toml', 0o444)
