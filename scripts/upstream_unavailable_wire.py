"""RFC 3261 section 16.7 downstream 503 wire checks, in Docker --network none.

Usage: python3 -Bu scripts/upstream_unavailable_wire.py KSIP_BINARY COMPONENT
The component routes users 100, 110 and 111 to single, serial and parallel targets.
"""
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from fork_challenge_wire import CONFIG, PEERS, PROXY, headers, no_packets, one, ready, receive, request, response

UNAVAILABLE = "503 Service Unavailable"
EXTRA = [b"Retry-After: 120", b"Contact: <sip:downstream@secret.invalid>",
         b"Content-Type: text/plain", b"X-Downstream: secret"]
BODY = b"downstream private error"


def invite_for(case, user):
    return request("INVITE", case).replace(b"sip:111@", f"sip:{user}@".encode())


def send_final(peer, forwarded, case, status, tag, duplicate=False):
    extra, body = (EXTRA, BODY) if status == UNAVAILABLE else ([], b"")
    response(peer, forwarded, status, tag, extra, body)
    ack = receive(peer, b"ACK ", case)
    assert one(ack, "cseq") == b"1 ACK"
    assert headers(ack, "via") == headers(forwarded, "via")[:1]
    assert one(ack, "to").endswith(b";tag=" + tag.encode())
    if duplicate:
        response(peer, forwarded, status, tag, extra, body)
        assert receive(peer, b"ACK ", case) == ack, "duplicate response changed downstream ACK"


def check_negative(client, invite, case, status, tag):
    final = receive(client, f"SIP/2.0 {status} ".encode(), case)
    assert one(final, "to").endswith(b";tag=" + tag.encode()), final[:300]
    if status == 500:
        assert final.startswith(b"SIP/2.0 500 Server Internal Error\r\n")
        for name in ("retry-after", "contact", "content-type", "x-downstream"):
            assert not headers(final, name), (name, final[:300])
        assert one(final, "content-length") == b"0"
        assert final.partition(b"\r\n\r\n")[2] == b""
    client.sendto(invite, PROXY)
    assert receive(client, f"SIP/2.0 {status} ".encode(), case) == final
    assert receive(client, f"SIP/2.0 {status} ".encode(), case, timeout=2) == final
    ack = invite.replace(b"INVITE ", b"ACK ", 1).replace(b"CSeq: 1 INVITE", b"CSeq: 1 ACK")
    ack = ack.replace(one(invite, "to"), one(final, "to"), 1)
    client.sendto(ack, PROXY)
    no_packets(client, 1.3)


def run_case(client, peers, case, mode, entries, selected, selected_tag):
    user = {"single": "100", "serial": "110", "parallel": "111"}[mode]
    invite = invite_for(case, user)
    client.sendto(invite, PROXY)
    first = receive(peers[0], b"INVITE ", case)
    receive(client, b"SIP/2.0 100 ", case)
    forwarded = [first, None]
    if mode == "parallel":
        forwarded[1] = receive(peers[1], b"INVITE ", case)
        assert headers(first, "via")[0] != headers(forwarded[1], "via")[0]
    elif mode == "single":
        no_packets(peers[1], .1)
    for index, status, tag in entries:
        if status.startswith("200 "):
            response(peers[index], forwarded[index], status, tag,
                     [b"Contact: <sip:winner@127.0.0.4:15071>"])
        else:
            send_final(peers[index], forwarded[index], case, status, tag,
                       duplicate=(status == UNAVAILABLE))
        if mode == "serial" and index == 0:
            forwarded[1] = receive(peers[1], b"INVITE ", case)
            assert headers(first, "via")[0] != headers(forwarded[1], "via")[0]
            # Both original 503 and its duplicate must launch only one branch.
            no_packets(peers[1], .15)
    if selected == 200:
        final = receive(client, b"SIP/2.0 200 OK", case)
        assert one(final, "to").endswith(b";tag=" + selected_tag.encode())
        assert headers(final, "contact") == [b"<sip:winner@127.0.0.4:15071>"]
    else:
        check_negative(client, invite, case, selected, selected_tag)
    print(f"PASS {case}", flush=True)


def run(client, peers):
    run_case(client, peers, "single-503", "single", [(0, UNAVAILABLE, "single")], 500, "single")
    for reverse in (False, True):
        entries = [(0, UNAVAILABLE, "primary"), (1, UNAVAILABLE, "alternate")]
        if reverse:
            entries.reverse()
        run_case(client, peers, f"parallel-503-{int(reverse)}", "parallel", entries, 500, entries[0][2])
        entries = [(0, UNAVAILABLE, "primary"), (1, "504 Gateway Timeout", "timeout")]
        if reverse:
            entries.reverse()
        run_case(client, peers, f"parallel-504-{int(reverse)}", "parallel", entries, 504, "timeout")
    run_case(client, peers, "serial-503", "serial",
             [(0, UNAVAILABLE, "primary"), (1, UNAVAILABLE, "alternate")], 500, "primary")
    run_case(client, peers, "serial-504", "serial",
             [(0, UNAVAILABLE, "primary"), (1, "504 Gateway Timeout", "timeout")], 504, "timeout")
    run_case(client, peers, "serial-200", "serial",
             [(0, UNAVAILABLE, "primary"), (1, "200 OK", "winner")], 200, "winner")


def main():
    if not Path("/.dockerenv").is_file() or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise SystemExit("run inside Docker --network none")
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as client, \
            socket.socket(type=socket.SOCK_DGRAM) as primary, socket.socket(type=socket.SOCK_DGRAM) as alternate:
        client.bind(("127.0.0.2", 15061))
        for sock, address in zip((primary, alternate), PEERS):
            sock.bind(address)
        path = Path(tmp) / "server.toml"
        path.write_text(CONFIG)
        shutil.copyfile(sys.argv[2], path.with_name("router.wasm"))
        with subprocess.Popen([sys.argv[1], "--config", str(path)]) as server:
            try:
                ready(client, server)
                run(client, (primary, alternate))
            finally:
                server.terminate()
                server.wait(timeout=10)
            assert server.returncode == 0


if __name__ == "__main__":
    main()
