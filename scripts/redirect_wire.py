"""Real-process redirect policy wire gate, isolated in Docker --network none.

Usage: python3 -Bu scripts/redirect_wire.py KSIP_BINARY PROXY_WASM [--csharp]
"""
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from fork_challenge_wire import (CONFIG, PEERS, PROXY, branch_ack, headers,
                                 no_packets, one, ready, receive, request, response)

TARGET = b"sip:112@127.0.0.4:15071"


def req(method, case, user="112", to=None):
    return request(method, case, to).replace(b"sip:111@sip.lab.invalid",
                                              f"sip:{user}@sip.lab.invalid".encode())


def start(client, primary, case, user="112"):
    invite = req("INVITE", case, user)
    client.sendto(invite, PROXY)
    forwarded = receive(primary, b"INVITE ", case)
    receive(client, b"SIP/2.0 100 ", case)
    return invite, forwarded


def final_and_ack(client, invite, case, code, user="112", clean=True):
    final = receive(client, f"SIP/2.0 {code} ".encode(), case)
    if clean:
        assert not headers(final, "contact") and not headers(final, "x-untrusted"), final
        assert not final.partition(b"\r\n\r\n")[2], final
    client.sendto(invite, PROXY)
    assert receive(client, f"SIP/2.0 {code} ".encode(), case) == final
    client.sendto(req("ACK", case, user, one(final, "to")), PROXY)
    return final


def redirected(client, primary, alternate, case, contact):
    invite, first = start(client, primary, case)
    # A retransmission while the first branch is pending must not create a branch.
    client.sendto(invite, PROXY)
    assert one(receive(client, b"SIP/2.0 100 ", case), "cseq") == b"1 INVITE"
    no_packets(primary, .15)
    extra = [b"Contact: " + contact, b"X-Untrusted: never-copy"]
    response(primary, first, "302 Moved Temporarily", "redirect", extra, b"untrusted body")
    branch_ack(primary, first, case, "redirect")
    second = receive(alternate, b"INVITE ", case)
    assert second.split(b"\r\n", 1)[0] == b"INVITE " + TARGET + b" SIP/2.0", second
    assert headers(second, "via")[0] != headers(first, "via")[0], (first, second)
    assert not headers(second, "x-untrusted") and b"untrusted body" not in second
    assert headers(second, "contact") == headers(first, "contact")
    # Repeated 3xx may be ACKed again, but cannot generate another INVITE.
    response(primary, first, "302 Moved Temporarily", "redirect", extra, b"untrusted body")
    branch_ack(primary, first, case, "redirect")
    no_packets(alternate, .15)
    return invite, first, second


def dialog(method, seq, case, final):
    contact = one(final, "contact")
    target = contact.split(b"<", 1)[1].split(b">", 1)[0]
    route = one(final, "record-route")
    return (method.encode() + b" " + target + b" SIP/2.0\r\n"
            + f"Via: SIP/2.0/UDP 127.0.0.2:15061;branch=z9hG4bK-{case}-{method}\r\n".encode()
            + b"From: " + one(final, "from") + b"\r\nTo: " + one(final, "to")
            + f"\r\nCall-ID: {case}@lab.invalid\r\nCSeq: {seq} {method}\r\n".encode()
            + b"Max-Forwards: 70\r\nRoute: " + route + b"\r\nContent-Length: 0\r\n\r\n")


def ok_to_bye(sock, bye):
    lines = [b"SIP/2.0 200 OK"]
    for name in ("via", "from", "to", "call-id", "cseq"):
        lines.extend(name.encode() + b": " + value for value in headers(bye, name))
    sock.sendto(b"\r\n".join(lines + [b"Content-Length: 0", b"", b""]), PROXY)


def success(client, primary, alternate, case, contact):
    invite, _, second = redirected(client, primary, alternate, case, contact)
    rr = one(second, "record-route")
    response(alternate, second, "200 OK", "answered",
             [b"Record-Route: " + rr, b"Contact: <" + TARGET + b">"])
    final = receive(client, b"SIP/2.0 200 ", case)
    assert not headers(final, "x-untrusted") and b"untrusted body" not in final
    client.sendto(invite, PROXY)
    assert receive(client, b"SIP/2.0 200 ", case) == final
    client.sendto(dialog("ACK", 1, case, final), PROXY)
    receive(alternate, b"ACK ", case)
    client.sendto(dialog("BYE", 2, case, final), PROXY)
    bye = receive(alternate, b"BYE ", case)
    assert one(bye, "cseq") == b"2 BYE"
    ok_to_bye(alternate, bye)
    assert one(receive(client, b"SIP/2.0 200 ", case), "cseq") == b"2 BYE"
    no_packets(primary, .15)
    print(f"PASS {case}: followed once, cached 200, ACK and BYE", flush=True)


def reject(client, primary, alternate, case, contacts):
    invite, first = start(client, primary, case)
    extra = [b"Contact: " + value for value in contacts] + [b"X-Untrusted: secret"]
    response(primary, first, "302 Moved Temporarily", "bad", extra, b"secret body")
    branch_ack(primary, first, case, "bad")
    final_and_ack(client, invite, case, 502)
    no_packets(alternate, .2)
    print(f"PASS {case}: rejected and ACKed without alternate or leaked fields", flush=True)


def run(client, primary, alternate):
    success(client, primary, alternate, "bracketed", b"<" + TARGET + b">")
    success(client, primary, alternate, "bare", TARGET)
    invite, _, second = redirected(client, primary, alternate, "busy", b"<" + TARGET + b">")
    response(alternate, second, "486 Busy Here", "busy")
    branch_ack(alternate, second, "busy", "busy")
    final_and_ack(client, invite, "busy", 486)
    no_packets(primary, .15)
    invite, _, second = redirected(client, primary, alternate, "loop", b"<" + TARGET + b">")
    response(alternate, second, "302 Moved Temporarily", "loop", [b"Contact: <" + TARGET + b">"])
    branch_ack(alternate, second, "loop", "loop")
    final_and_ack(client, invite, "loop", 502)
    no_packets(primary, .15)
    for case, contacts in (
        ("wrong-user", [b"<sip:113@127.0.0.4:15071>"]),
        ("wrong-host", [b"<sip:112@127.0.0.5:15071>"]),
        ("wrong-port", [b"<sip:112@127.0.0.4:15072>"]),
        ("multiple", [b"<" + TARGET + b">", b"<" + TARGET + b">"]),
        ("query", [b"<" + TARGET + b"?subject=secret>"]),
        ("unsupported", [b"<sips:112@127.0.0.4:15071>"]),
        ("expired", [b"<" + TARGET + b">;expires=0"]),
    ):
        reject(client, primary, alternate, case, contacts)
    invite, first = start(client, primary, "unavailable")
    response(primary, first, "503 Service Unavailable", "unavailable")
    branch_ack(primary, first, "unavailable", "unavailable")
    final_and_ack(client, invite, "unavailable", 500)
    no_packets(alternate, .2)
    invite, first = start(client, primary, "ordinary", "110")
    response(primary, first, "302 Moved Temporarily", "ordinary", [b"Contact: <" + TARGET + b">"])
    branch_ack(primary, first, "ordinary", "ordinary")
    final_and_ack(client, invite, "ordinary", 302, "110", clean=False)
    no_packets(alternate, .2)
    invite, first = start(client, primary, "cancel")
    client.sendto(req("CANCEL", "cancel"), PROXY)
    cancel_ok = receive(client, b"SIP/2.0 200 ", "cancel")
    assert one(cancel_ok, "cseq") == b"1 CANCEL"
    response(primary, first, "302 Moved Temporarily", "cancelled", [b"Contact: <" + TARGET + b">"])
    branch_ack(primary, first, "cancel", "cancelled")
    final_and_ack(client, invite, "cancel", 487)
    no_packets(alternate, .3)
    print("PASS busy, redirect loop, 503, ordinary routing and CANCEL", flush=True)


def disabled(client, primary, alternate):
    case = "disabled"
    invite = req("INVITE", case)
    client.sendto(invite, PROXY)
    receive(client, b"SIP/2.0 100 ", case)
    final_and_ack(client, invite, case, 500)
    for sock in (primary, alternate):
        no_packets(sock, .2)
    print("PASS absent redirect domain denies the guest target before relay", flush=True)


def main():
    if not Path("/.dockerenv").is_file() or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise SystemExit("run inside Docker --network none")
    if len(sys.argv) < 3 or sys.argv[3:] not in ([], ["--csharp"]):
        raise SystemExit(__doc__)
    config = CONFIG
    if sys.argv[3:]:
        config = config.replace("[routing]", '[routing]\nprofile = "csharp-proxy"')
    with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as primary, socket.socket(type=socket.SOCK_DGRAM) as alternate:
        client.bind(("127.0.0.2", 15061))
        for sock, address in zip((primary, alternate), PEERS):
            sock.bind(address)
        path = Path(tmp) / "server.toml"
        shutil.copyfile(sys.argv[2], path.with_name("router.wasm"))
        for check, extra in ((run, 'redirect_domain = "redirect.invalid"\n'), (disabled, "")):
            path.write_text(config + extra)
            with subprocess.Popen([sys.argv[1], "--config", str(path)]) as server:
                try:
                    ready(client, server)
                    check(client, primary, alternate)
                finally:
                    server.terminate()
                    server.wait(timeout=10)
                assert server.returncode == 0


if __name__ == "__main__":
    main()

