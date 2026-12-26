"""Loopback-only Linux process gates for authenticated KSIP location calls."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from wire import DOMAIN, INGRESS, OWNER, Endpoint, addr, invite


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)


def prepare_node(stack, root, bind, users):
    directory = root / str(bind[1])
    directory.mkdir(mode=0o700)
    (directory / "users.ha1").write_text("".join(u.credentials() for u in users))
    shutil.copyfile(os.environ["KSIP_TEST_COMPONENT"], directory / "router.wasm")
    config = directory / "server.toml"
    config.write_text(f"""[server]
listen = "{addr(bind)}"
workers = 2
queue_capacity = 16

[routing]
component = "router.wasm"
allow_edits = false

[application]
domain = "{DOMAIN}"

[registrar]
advertised = "{addr(bind)}"
credentials = "users.ha1"
nonce_ttl_seconds = 30
""")
    # Exec preserves both supervisor-known PIDs before opening the listeners.
    process = subprocess.Popen([
        sys.executable, "-B", "-c",
        "import os,sys; sys.stdin.buffer.read(1) == b'+' or sys.exit(2); "
        "os.execv(sys.argv[1], sys.argv[1:])",
        os.environ["KSIP_BIN"], "--config", str(config),
    ], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    stack.callback(stop, process)
    return process, config


def start(*nodes):
    for process, _ in nodes:
        process.stdin.write(b"+")
        process.stdin.close()


def ready(process, client, server):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        assert process.poll() is None, "node exited before REGISTER"
        try:
            client.register(server, challenge_timeout=0.3)
            return
        except TimeoutError:
            continue
    raise AssertionError("no REGISTER response within startup deadline")


def control(stack, root, alice, bob):
    local = prepare_node(stack, root, INGRESS, [alice, bob])
    start(local)
    ready(local[0], alice, INGRESS)
    invite(alice, bob, egress=INGRESS, denied=(404,))
    bob.register(INGRESS)
    invite(alice, bob, egress=INGRESS)
    bob.register(INGRESS, expires=0)
    invite(alice, bob, egress=INGRESS, denied=(404,))
    print("PASS single registrar, missing contact, registered INVITE/ACK/BYE and deletion")


def isolated(stack, root, alice, bob):
    local = prepare_node(stack, root, INGRESS, [alice])
    remote = prepare_node(stack, root, OWNER, [bob])
    start(local, remote)
    ready(local[0], alice, INGRESS)
    ready(remote[0], bob, OWNER)
    invite(alice, bob, egress=OWNER, denied=(404,))
    assert remote[0].poll() is None and local[0].poll() is None
    print("PASS independent nodes cannot route to another registrar by default")


def run(scenario):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ksip-wire-")))
        alice = Endpoint(stack, "alice")
        bob = Endpoint(stack, "bob")
        scenario(stack, root, alice, bob)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    os.umask(0o077)
    run(control)
    run(isolated)
