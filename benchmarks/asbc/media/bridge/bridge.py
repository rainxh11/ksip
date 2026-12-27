"""One WS call through two isolated proxies, two PBXs and one RTP relay."""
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


def call(ws):
    assert sessions() == []
    offer = ("v=0\r\no=client 1 1 IN IP4 127.0.0.1\r\ns=echo\r\nc=IN IP4 127.0.0.1\r\n"
             "t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n")
    invite = sip.request("INVITE", 3, target="sip:100@local.sip")
    cid, = sip.fields(invite, "Call-ID")
    with socket.socket(type=socket.SOCK_DGRAM) as rtp:
        rtp.bind((sip.HOST, 40000))
        rtp.settimeout(.06)
        ws.send(invite.replace("Content-Length: 0\r\n\r\n",
                f"Content-Type: application/sdp\r\nContent-Length: {len(offer)}\r\n\r\n{offer}"))
        final = sip.receive_final(ws)
        assert sip.fields(final, "Call-ID") == [cid] and sip.TOKEN not in final
        assert sip.fields(final, "CSeq") == ["3 INVITE"]
        body = final.split("\r\n\r\n")[1]
        assert "c=IN IP4 127.0.0.1\r\n" in body
        port = int(re.search(r"(?m)^m=audio (\d+) RTP/AVP 0\b", body)[1])
        assert 10000 <= port <= 10100
        contact, = sip.fields(final, "Contact")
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
        trunk_id, = sessions()
        assert trunk_id != cid and relay.ng("query", **{"call-id": trunk_id})["tags"]
        print("PASS answered WS dialog and separate live trunk relay")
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
        stats = relay.ng("query", **{"call-id": trunk_id})
        assert stats["totals"]["RTP"]["packets"] >= 4, "insufficient relayed RTP"
        print("PASS two distinct PCMU payloads returned to WS caller with relay traffic")
        send("BYE", 4)
        reply = sip.receive_final(ws)
        assert sip.fields(reply, "CSeq") == ["4 BYE"] and sip.fields(reply, "Call-ID") == [cid]
        relay.wait_removed(trunk_id)
        assert sessions() == []
        print("PASS WS BYE confirmed and trunk relay released")


def main(target):
    if not __debug__:
        raise RuntimeError("wire checks require assertions")
    check_network()
    assert target in ("rust", "go", "csharp", "kamailio")
    relay.health()
    store.check_scope()
    with access.router(target, True, 256, media_lab=True) as (ws, pid, path, token):
        ws.sock.settimeout(15)
        access.register(ws, 1)
        with access.refresh_while_routing(path):
            access.management_exchange(ws, token)
            access.feature_exchange(ws, target)
            access.outbound(ws)
            result = access.load.measure(ws, pid, target, 30, 10, topology=True)
            assert result["clean"], "inbound calls failed before gateway handoff"
            print(f"PASS 30 inbound SIPp dialogs, {result['requests_s']} requests/s, "
                  f"{result['peak_pss_mib']} MiB peak access PSS")
            Path("/tmp/registered").touch()
            deadline = time.monotonic() + 25
            while not Path("/tmp/ready").exists():
                assert time.monotonic() < deadline, "gateway startup timeout"
                time.sleep(.1)
            call(ws)


if __name__ == "__main__":
    main(sys.argv[1])
