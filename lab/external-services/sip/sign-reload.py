"""Sign only the two synthetic probes. No private key leaves the signer's tmpfs."""
import hashlib
from pathlib import Path
import subprocess

root = Path("/deploy")
key = "/tmp/operator.key"
subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True)
public = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"])
(root / "operator.pub").write_bytes(public[-32:])


def digest(name):
    return hashlib.sha256((Path("/target") / name).read_bytes()).hexdigest()


def prepare(name, expected, artifact, fallback=False):
    config = hashlib.sha256(b'{"domain":"lab.invalid"}').hexdigest()
    manifest = (f'expected={expected}\ngeneration={expected+1}\ncomponent="{artifact}"\n'
                f'sha256="{digest(artifact)}"\nconfig_digest="{config}"\nstate_schema=1\n'
                'world="ksip:routing/router@0.1.0"\n')
    if fallback:
        manifest += f'fallback_sha256="{digest("managed.wasm")}"\n'
    path = root / name
    path.write_text(manifest)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key,
                    "-in", str(path), "-out", str(path) + ".sig"], check=True)


assert digest("managed.wasm") != digest("candidate.wasm")
prepare("activate", 1, "candidate.wasm", True)
prepare("rollback", 2, "managed.wasm")
for path in root.iterdir():
    path.chmod(0o644)
