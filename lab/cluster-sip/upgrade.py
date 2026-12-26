"""Restart-based mixed-version cluster and checkpoint compatibility gate (Linux)."""
import hashlib
import json
import os
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from live import paired, published, stop
from wire import INGRESS, OWNER, Endpoint, cancel, invite


def binary(name):
    path = Path(os.environ[name]).resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"{name} must be an executable file")
    return str(path)


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    old, new = binary("KSIP_OLD_BIN"), binary("KSIP_BIN")
    if digest(old) == digest(new):
        raise SystemExit("old and new binaries must have different content")
    component = Path(os.environ["KSIP_TEST_COMPONENT"]).resolve(strict=True)
    if not component.is_file():
        raise SystemExit("KSIP_TEST_COMPONENT must be a file")
    os.umask(0o077)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ksip-upgrade-")))
        alice, bob = Endpoint(stack, "alice"), Endpoint(stack, "bob")
        checkpoint = None
        combinations = (("old-old", old, old), ("old-new", old, new),
                        ("new-old", new, old), ("new-new", new, new),
                        ("rollback old-old", old, old))
        for index, (label, owner_bin, replica_bin) in enumerate(combinations):
            stage = root / f"stage-{index}"
            stage.mkdir(mode=0o700)
            pair = paired(stack, stage, alice, bob, epoch=101 + index,
                          previous=checkpoint, owner_binary=owner_bin,
                          replica_binary=replica_bin)
            if checkpoint is not None:
                invite(alice, bob, egress=OWNER, denied=(404,))
                empty = published(pair, bob, False)
                bob.register(OWNER)
                published(pair, bob, True, empty)
            else:
                published(pair, bob, True)
            time.sleep(0.15)
            invite(alice, bob, egress=OWNER)
            cancel(alice, bob)
            print(f"PASS {label}: checkpoint fencing, two-hop call and CANCEL", flush=True)
            checkpoint = pair[2].parent
            stop(pair[0])
            time.sleep(3.3)
            invite(alice, bob, egress=OWNER, denied=(404, 480, 503))
            assert pair[1].poll() is None, "replica exited after owner loss"
            stop(pair[1])
            print(f"PASS {label}: owner loss denies stale routing", flush=True)

        # Work on a private copy: rejection must leave these exact bytes intact.
        bad = root / "future-state"
        bad.mkdir(mode=0o700)
        original = (checkpoint / "cluster.snapshot").read_bytes()
        assert json.loads(original)["version"] == 1
        assert original.count(b'"version":1,') == 1
        future = bad / "cluster.snapshot"
        future.write_bytes(original.replace(b'"version":1,', b'"version":255,'))
        before = future.read_bytes()
        stage = root / "future"
        stage.mkdir(mode=0o700)
        diagnostics = stage / "replica.log"
        log = stack.enter_context(diagnostics.open("xb"))
        pair = paired(stack, stage, alice, bob, epoch=200, previous=bad,
                      owner_binary=new, replica_binary=new, replica_diagnostics=log)
        # Disk and socket checks happen off the packet loop. The failed
        # partition must remain unavailable even after a fresh owner update.
        deadline = time.monotonic() + 5
        while b"Cluster session failed, remote authority revoked" not in diagnostics.read_bytes():
            assert pair[1].poll() is None and time.monotonic() < deadline, "missing partition failure"
            time.sleep(0.05)
        invite(alice, bob, egress=OWNER, denied=(404,))
        bob.register(OWNER)
        time.sleep(1.1)
        alice.register(INGRESS)
        invite(alice, bob, egress=OWNER, denied=(404,))
        assert all(p.poll() is None for p in pair[:2]), "local registration must stay available"
        stop(pair[1])
        assert future.read_bytes() == before, "unsupported checkpoint was overwritten"
        assert not (bad / "cluster.snapshot.next").exists(), "unexpected staging file"
        stop(pair[0])
        print("PASS future checkpoint rejected without overwrite, remote delivery denied and local REGISTER available", flush=True)
        print("PASS restart-based upgrade and rollback; active calls do not survive process loss", flush=True)


if __name__ == "__main__":
    main()
