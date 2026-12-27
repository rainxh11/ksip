"""One WS call through two isolated proxies, two PBXs and one RTP relay."""
from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import sys
import time

import access_server_wire as sip
import probe as access
import relay
import store

RELAY_BROWSER = os.getenv("BRIDGE_RELAY") == "1"
if RELAY_BROWSER:
    from trunk import Trunk


def check_network():
    assert __debug__ and Path("/.dockerenv").is_file()
    assert set(os.listdir("/sys/class/net")) == {"lo", "eth0"}
    routes = Path("/proc/net/route").read_text().splitlines()[1:]
    assert routes and all(row.split()[1] != "00000000" for row in routes)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect(relay.RELAY)
        assert sock.getsockname()[0] == relay.SOURCE[0]


def sessions():
    result = relay.ng("list", limit=4)
    assert result["result"] == "ok"
    return result["calls"]


@contextmanager
def plain_peer():
    offer = ("v=0\r\no=client 1 1 IN IP4 127.0.0.1\r\ns=echo\r\nc=IN IP4 127.0.0.1\r\n"
             "t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
    with socket.socket(type=socket.SOCK_DGRAM) as rtp:
        rtp.bind((sip.HOST, 40000))
        rtp.settimeout(.06)
        def echo(body):
            assert "c=IN IP4 127.0.0.1\r\n" in body
            port = int(re.search(r"(?m)^m=audio (\d+) RTP/AVP 0\b", body)[1])
            assert 10000 <= port <= 10100
            for run in range(2):
                payload = secrets.token_bytes(160)
                for seq in range(1 + run * 64, 65 + run * 64):
                    rtp.sendto(struct.pack("!BBHII", 128, 0, seq, seq * 160, 12345) + payload, (sip.HOST, port))
                    try:
                        frame, peer = rtp.recvfrom(2048)
                    except socket.timeout:
                        continue
                    assert peer == (sip.HOST, port)
                    if frame[1] & 127 == 0 and frame.endswith(payload):
                        break
                    time.sleep(.02)
                else:
                    raise AssertionError("missing PCMU echo")
            print("PASS two distinct PCMU payloads returned to WS caller")
        yield offer, echo


def read_peer(stream, key):
    line = stream.readline(16385)
    assert len(line) <= 16384 and line.endswith(b"\n"), "invalid browser frame"
    data = json.loads(line)
    assert type(data) is dict and list(data) == [key], "unexpected browser event"
    return data[key]


@contextmanager
def browser_peer():
    # Only session descriptions cross this test-only channel. The existing
    # registered WS flow still owns SIP signaling, credentials and teardown.
    with socket.socket() as listener:
        listener.bind(("172.29.92.20", 19555))
        listener.listen(1)
        listener.settimeout(35)
        conn, peer = listener.accept()
        with conn, conn.makefile("rb") as stream:
            translated = os.getenv("BRIDGE_TRANSLATED") == "1"
            assert peer[0] == ("172.29.92.22" if translated else "172.29.92.21")
            client_ip = "172.29.94.21" if translated else "172.29.92.21"
            conn.settimeout(35)
            offer = read_peer(stream, "offer")
            assert isinstance(offer, str) and offer.isascii() and len(offer) <= 8192
            assert offer.startswith("v=0\r\n") and offer.endswith("\r\n")
            assert offer.count("\r\nm=") == 1 and " UDP/TLS/RTP/SAVPF 0" in offer
            assert "a=fingerprint:" in offer and "a=ice-ufrag:" in offer
            candidates = [line.split() for line in offer.splitlines() if line.startswith("a=candidate:")]
            assert any(len(parts) >= 8 and parts[4] == client_ip and parts[2].lower() == "udp"
                       for parts in candidates), f"no approved UDP candidate among {len(candidates)} candidates"

            def echo(body):
                assert "a=fingerprint:" in body and "a=ice-ufrag:" in body, "missing WebRTC answer"
                ip, low, high = (relay.RELAY[0], 30000, 30100) if RELAY_BROWSER else ("172.29.92.20", 10000, 10100)
                assert " UDP/TLS/RTP/SAVPF 0" in body and f" {ip} " in body
                answer_candidates = [line.split() for line in body.splitlines() if line.startswith("a=candidate:")]
                approved = [c for c in answer_candidates if len(c) >= 8 and c[4] == ip
                            and c[2].lower() == "udp" and low <= int(c[5]) <= high]
                assert approved, f"no approved gateway UDP candidate among {len(answer_candidates)} candidates"
                print(f"PASS approved ICE candidates on both sides ({len(approved)} on gateway)")
                conn.sendall(json.dumps({"answer": body}).encode() + b"\n")
                assert read_peer(stream, "success") is True
                print("PASS Chromium negotiated encrypted media and decoded the echo")

            yield offer, echo
            conn.sendall(b'{"done":true}\n')


def call(ws, user="m-alice", token=sip.TOKEN):
    assert sessions() == []
    invite = sip.request("INVITE", 3, target="sip:100@local.sip", token=token).replace("m-alice", user)
    cid, = sip.fields(invite, "Call-ID")
    endpoint = browser_peer if os.getenv("BRIDGE_WEBRTC") == "1" else plain_peer
    with endpoint() as (offer, echo), (Trunk(cid) if RELAY_BROWSER else nullcontext()) as trunk:
        ws.send(invite.replace("Content-Length: 0\r\n\r\n",
                f"Content-Type: application/sdp\r\nContent-Length: {len(offer)}\r\n\r\n{offer}"))
        if trunk:
            trunk.invite(offer)
        final = sip.receive_final(ws)
        assert sip.fields(final, "Call-ID") == [cid] and token not in final
        assert sip.fields(final, "CSeq") == ["3 INVITE"]
        body = final.split("\r\n\r\n")[1]
        assert body, "missing audio answer"
        contact, = sip.fields(final, "Contact")
        assert contact == f"<sip:{user}@127.0.0.1:5060>"
        uri = contact.split("<")[1].split(">")[0]
        routes = sip.fields(final, "Record-Route")
        assert routes
        dialog = "".join(f"{key}: {sip.fields(final, key)[0]}\r\n" for key in ("From", "To", "Call-ID"))
        dialog += "".join(f"Route: {route}\r\n" for route in reversed(routes))

        def send(method, seq):
            ws.send(f"{method} {uri} SIP/2.0\r\n"
                    f"Via: SIP/2.0/WS browser.invalid;branch=z9hG4bK{secrets.token_hex(8)};rport\r\n"
                    f"{dialog}CSeq: {seq} {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")

        send("ACK", 3)
        if trunk:
            trunk.forward("ACK")
        trunk_id, = sessions()
        if trunk:
            assert trunk_id == trunk.call_id
        assert trunk_id != cid and relay.ng("query", **{"call-id": trunk_id})["tags"]
        print("PASS answered WS dialog and separate live trunk relay")
        echo(body)
        stats = relay.ng("query", **{"call-id": trunk_id})
        assert stats["totals"]["RTP"]["packets"] >= 4, "insufficient relayed RTP"
        print("PASS trunk relay counted RTP traffic")
        send("BYE", 4)
        if trunk:
            trunk.forward("BYE")
        reply = sip.receive_final(ws)
        assert sip.fields(reply, "CSeq") == ["4 BYE"] and sip.fields(reply, "Call-ID") == [cid]
        relay.wait_removed(trunk_id)
        assert sessions() == []
        print("PASS WS BYE confirmed and trunk relay released")


@contextmanager
def registered(target):
    if os.getenv("BRIDGE_INTEGRATED") == "1":
        import integrated
        with integrated.exercise(target, 30, 10, 256, media_lab=True) as ready:
            yield ready
        return
    store.check_scope()
    with access.router(target, True, 256, media_lab=True) as (ws, pid, path, token):
        ws.sock.settimeout(15)
        access.register(ws, 1)
        with access.refresh_while_routing(path):
            access.management_exchange(ws, token)
            access.feature_exchange(ws, target)
            access.outbound(ws)
            yield ws, None, access.load.measure(ws, pid, target, 30, 10, topology=True)


def main(target):
    if not __debug__:
        raise RuntimeError("wire checks require assertions")
    check_network()
    assert target in ("rust", "go", "csharp", "kamailio")
    relay.health()
    with registered(target) as (ws, bob, result):
        assert result["clean"], "inbound calls failed before gateway handoff"
        print(f"PASS 30 inbound SIPp dialogs, {result['requests_s']} requests/s, "
              f"{result['peak_pss_mib']} MiB peak access PSS")
        Path("/tmp/registered").touch()
        deadline = time.monotonic() + 25
        while not Path("/tmp/ready").exists():
            assert time.monotonic() < deadline, "gateway startup timeout"
            time.sleep(.1)
        ws.sock.settimeout(15)
        call(ws)
        if bob:
            import integrated
            integrated.tenants.quiet(bob)
            bob.sock.settimeout(15)
            call(bob, "m-bob", integrated.BOB_TOKEN)
            integrated.tenants.quiet(ws)
            print("PASS isolated tenant calls shared the live trunk")


if __name__ == "__main__":
    main(sys.argv[1])
