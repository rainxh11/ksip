"""Loopback-only Linux process gates for authenticated KSIP location calls."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from wire import DOMAIN, INGRESS, OWNER, Endpoint, addr, cancel, invite, quiet, wait_for_abort, wait_quota


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)


def prepare_node(stack, root, bind, users, *, binary=None):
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
        binary or os.environ["KSIP_BIN"], "--config", str(config),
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


def paired(stack, root, alice, bob, *, epoch=11, previous=None, wait_ms=0,
           owner_binary=None, replica_binary=None, expect_replica_failure=False):
    channels = root / "sockets"
    channels.mkdir(mode=0o700)
    checkpoint = previous or root / "state"
    if previous is None:
        checkpoint.mkdir(mode=0o700)
    replica = prepare_node(stack, root, INGRESS, [alice], binary=replica_binary)
    owner = prepare_node(stack, root, OWNER, [bob], binary=owner_binary)
    for node, peer, role, number, endpoint in (
        (owner, replica, "owner", 1, INGRESS),
        (replica, owner, "replica", 2, OWNER),
    ):
        with node[1].open("a") as config:
            config.write(f"""
[registrar.cluster]
role = "{role}"
node = {number}
epoch = {epoch}
peer_node = {3 - number}
peer_epoch = {epoch}
peer_uid = {os.getuid()}
peer_pid = {peer[0].pid}
peer_sip = "{addr(endpoint)}"
socket_dir = "{channels}"
tenant = "test"
aors = ["{bob.aor}"]
""")
            if role == "replica":
                config.write(f'checkpoint_dir = "{checkpoint}"\n')
                if wait_ms:
                    config.write(f"registration_wait_ms = {wait_ms}\n")
    start(owner)
    if previous is None:
        ready(owner[0], bob, OWNER)
    else:
        deadline = time.monotonic() + 10
        while not (channels / "delivery.sock").exists():
            assert owner[0].poll() is None and time.monotonic() < deadline, "restart failed"
            time.sleep(0.02)
    start(replica)
    if expect_replica_failure:
        assert replica[0].wait(timeout=20) != 0, "replica accepted invalid checkpoint"
        assert owner[0].poll() is None, "owner exited during checkpoint rejection"
        return owner[0], replica[0], checkpoint / "cluster.snapshot", epoch
    ready(replica[0], alice, INGRESS)
    return owner[0], replica[0], checkpoint / "cluster.snapshot", epoch


def published(pair, bob, active, after=0):
    owner, replica, path, epoch = pair
    end = time.monotonic() + 6
    while time.monotonic() < end:
        assert owner.poll() is None and replica.poll() is None, "cluster node exited"
        if path.exists():
            assert path.stat().st_mode & 0o777 == 0o600
            snapshot = json.loads(path.read_bytes())
            assert (snapshot["version"], snapshot["node"]) == (1, 1)
            if snapshot["epoch"] < epoch:
                time.sleep(0.03)
                continue
            assert snapshot["epoch"] == epoch
            entry, = snapshot["entries"]
            assert (entry["tenant"], entry["aor"]) == ("test", bob.aor)
            contacts = entry["contacts"]
            if entry["revision"] > after and bool(contacts) == active:
                if active:
                    item, = contacts
                    assert item["uri"] == bob.contact and item["expires"] > time.time()
                    assert item["flow"] > 0
                return entry["revision"]
        time.sleep(0.03)
    raise AssertionError("replica did not checkpoint the expected binding revision")


def replication(stack, root, alice, bob):
    pair = paired(stack, root, alice, bob)
    first = published(pair, bob, True)
    bob.register(OWNER, expires=45)
    refresh = published(pair, bob, True, first)
    bob.register(OWNER, expires=0)
    removed = published(pair, bob, False, refresh)
    invite(alice, bob, egress=OWNER, denied=(404,))
    bob.register(OWNER, expires=3)
    short = published(pair, bob, True, removed)
    expired = published(pair, bob, False, short)
    invite(alice, bob, egress=OWNER, denied=(404,))
    bob.register(OWNER)
    published(pair, bob, True, expired)
    print("PASS durable remote projections for REGISTER, refresh, removal, expiry and return")
    stop(pair[0])
    time.sleep(3.3)
    alice.register(INGRESS)
    invite(alice, bob, egress=OWNER, denied=(404, 480, 503))
    assert pair[1].poll() is None
    print("PASS owner loss denies stale contacts and preserves local registration")
    stop(pair[1])
    restart = root / "restart"
    restart.mkdir(mode=0o700)
    fresh = paired(stack, restart, alice, bob, epoch=12, previous=pair[2].parent)
    # Both clients still own their original sockets and all HA1 values match.
    # The earlier disk snapshot contains a valid, unexpired bob registration.
    invite(alice, bob, egress=OWNER, denied=(404,))
    empty = published(fresh, bob, False)
    bob.register(OWNER)
    published(fresh, bob, True, empty)
    time.sleep(0.15)
    invite(alice, bob, egress=OWNER)
    print("PASS fenced restart rejects old checkpoint and routes after fresh registration")


def cross_node(stack, root, alice, bob):
    pair = paired(stack, root, alice, bob)
    initial = published(pair, bob, True)
    # The store worker replaces the file before the SIP loop acknowledges it.
    time.sleep(0.15)
    invite(alice, bob, egress=OWNER)
    print("PASS owner-mediated two-hop INVITE/180/200/ACK/BYE/200")
    cancel(alice, bob)
    print("PASS two-hop CANCEL, 487 and both non-2xx ACKs")
    invite(alice, bob, egress=OWNER, before_ack=lambda: bob.register(OWNER, expires=0))
    published(pair, bob, False, initial)
    invite(alice, bob, egress=OWNER, denied=(404,))
    print("PASS registration removal preserves dialog ACK/BYE and denies new calls")


def deferred(stack, root, alice, bob):
    pair = paired(stack, root, alice, bob, wait_ms=2500)
    first = published(pair, bob, True)
    bob.register(OWNER, expires=0)
    offline = published(pair, bob, False, first)
    time.sleep(0.15)
    invite(alice, bob, egress=OWNER, parked=lambda: bob.register(OWNER))
    published(pair, bob, True, offline)
    print("PASS offline retransmission and one late branch after remote REGISTER")
    for cancelling in (True, False):
        first = published(pair, bob, True, offline)
        bob.register(OWNER, expires=0)
        offline = published(pair, bob, False, first)
        time.sleep(0.15)
        wait_for_abort(alice, bob, cancel_wait=cancelling)
        bob.register(OWNER)
        published(pair, bob, True, offline)
        quiet(alice, bob, seconds=0.65)
        print("PASS late REGISTER cannot revive wait after", "CANCEL" if cancelling else "480")
    first = published(pair, bob, True, offline)
    bob.register(OWNER, expires=0)
    offline = published(pair, bob, False, first)
    time.sleep(0.15)

    def replace_grants():
        alice.register(INGRESS, expires=0)
        alice.register(INGRESS)
        bob.register(OWNER)

    wait_for_abort(alice, bob, before_final=replace_grants)
    published(pair, bob, True, offline)
    invite(alice, bob, egress=OWNER)
    print("PASS source deregistration and return fence old wait, fresh call succeeds")
    first = published(pair, bob, True, offline)
    bob.register(OWNER, expires=0)
    published(pair, bob, False, first)
    time.sleep(0.15)
    wait_quota(alice, bob)
    print("PASS eight simultaneous waits, excess denial and quota recovery")
    wait_for_abort(alice, bob, before_final=lambda: stop(pair[0]))
    invite(alice, bob, egress=OWNER, denied=(404,))
    print("PASS owner loss during wait expires locally and denies new parking")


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
    run(replication)
    run(cross_node)
    run(deferred)
