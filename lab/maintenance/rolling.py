"""Run two real, independently drained UDP proxies on isolated loopback."""
import hashlib
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

import wire


OLD, NEW = Path("/bin/ksip-old"), Path("/bin/ksip-new")
A, B = ("127.0.0.1", 15060), ("127.0.0.1", 15061)
UAS = ("127.0.0.1", 15070)
wire.SOURCE = ("127.0.0.1", 15080)


def addr(peer):
    return f"{peer[0]}:{peer[1]}"


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)


def launch(stack, binary, peer, invalid=False):
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    config = directory / "server.toml"
    template = Path("server-long.toml").read_text()
    config.write_text(template.replace("0.0.0.0:5060", addr(peer))
                      .replace("172.29.97.10:5060", addr(peer))
                      .replace("172.29.97.11:5060", addr(UAS))
                      .replace("172.29.97.20:5061", addr(wire.SOURCE)))
    guest = directory / "router.wasm"
    if invalid:
        guest.write_bytes(b"invalid component")
    else:
        shutil.copyfile("/router.wasm", guest)
    proc = subprocess.Popen([binary, "--config", config])
    stack.callback(stop, proc)
    return proc


def health(client, peer, process, expected=200):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        assert process.poll() is None, "proxy exited before readiness"
        token = uuid.uuid4().hex
        wire.KSIP = peer
        client.sendto(wire.request("OPTIONS", token, "z9hG4bK-" + token,
                                   uri="sip:health@localhost"), peer)
        try:
            wire.receive(client, token, expected, "OPTIONS", .2)
            return
        except AssertionError as exc:
            if not str(exc).startswith("missing "):
                raise
    raise AssertionError(f"{peer} did not reach health {expected}")


def downstream(server, peer, call, method):
    data, source = server.recvfrom(65535)
    message = data.decode("ascii")
    assert source == peer and message.startswith(method + " ")
    assert wire.field(message, "Call-ID") == call
    if method == "ACK":
        return
    headers = "".join(f"Via: {v}\r\n" for v in wire.fields(message, "Via"))
    to = wire.field(message, "To")
    if method == "INVITE":
        to += ";tag=rolling-uas"
        headers += f"Contact: <sip:100@{addr(UAS)}>\r\n"
        routes = wire.fields(message, "Record-Route")
        assert len(routes) == 1 and addr(peer) in routes[0]
        headers += f"Record-Route: {routes[0]}\r\n"
    else:
        assert ";tag=rolling-uas" in to
    headers += f"To: {to}\r\n"
    for name in ("From", "Call-ID", "CSeq"):
        headers += f"{name}: {wire.field(message, name)}\r\n"
    server.sendto(f"SIP/2.0 200 OK\r\n{headers}Content-Length: 0\r\n\r\n".encode(), peer)


def establish(client, server, peer):
    wire.KSIP = peer
    call = uuid.uuid4().hex + "@lab.invalid"
    branch = "z9hG4bK-" + uuid.uuid4().hex
    invite = wire.request("INVITE", call, branch)
    client.sendto(invite, peer)
    downstream(server, peer, call, "INVITE")
    response = wire.receive(client, call, 200, "INVITE")
    route = wire.field(response, "Record-Route")
    assert addr(peer) in route
    dialog = dict(to=wire.field(response, "To"), uri=f"sip:100@{addr(UAS)}",
                  routes=f"Route: {route}\r\n")
    client.sendto(wire.request("ACK", call, branch + "-ack", **dialog), peer)
    downstream(server, peer, call, "ACK")

    def hangup():
        wire.KSIP = peer
        client.sendto(wire.request("BYE", call, branch + "-bye", cseq=2, **dialog), peer)
        downstream(server, peer, call, "BYE")
        wire.receive(client, call, 200, "BYE")
    return hangup


def run():
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with OLD.open("rb") as old_file, NEW.open("rb") as new_file:
        assert hashlib.file_digest(old_file, "sha256").digest() != hashlib.file_digest(
            new_file, "sha256").digest(), "two distinct binaries required"
    with ExitStack() as stack:
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.bind(wire.SOURCE)
        server.bind(UAS)
        server.settimeout(5)
        nodes = {peer: launch(stack, OLD, peer) for peer in (A, B)}
        for peer, process in nodes.items():
            health(client, peer, process)
        for retiring, serving in ((A, B), (B, A)):
            hangup = establish(client, server, retiring)
            old = nodes[retiring]
            old.terminate()
            health(client, retiring, old, 503)
            token = uuid.uuid4().hex
            client.sendto(wire.request("INVITE", token, "z9hG4bK-" + token), retiring)
            wire.receive(client, token, 503, "INVITE")
            establish(client, server, serving)()
            hangup()
            assert old.wait(timeout=100) == 0
            health(client, serving, nodes[serving])
            print("PASS pinned BYE, admission and clean drain", addr(retiring))
            if retiring == A:
                rejected = launch(stack, NEW, retiring, invalid=True)
                assert rejected.wait(timeout=8) > 0
                establish(client, server, serving)()
                rollback = launch(stack, OLD, retiring)
                health(client, retiring, rollback)
                establish(client, server, retiring)()
                rollback.terminate()
                assert rollback.wait(timeout=100) == 0
                print("PASS invalid guest rejected, sibling call and previous binary rollback")
            nodes[retiring] = launch(stack, NEW, retiring)
            health(client, retiring, nodes[retiring])
            establish(client, server, retiring)()
            print("PASS upgraded call", addr(retiring))
        for peer in (A, B):
            health(client, peer, nodes[peer])
        for process in nodes.values():
            process.terminate()
        for process in nodes.values():
            assert process.wait(timeout=100) == 0
        print("PASS both replacements drained cleanly")


if __name__ == "__main__":
    run()
