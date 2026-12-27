"""A synchronous single-dialog signaling fixture. No media socket or routing input."""
import re
import secrets
import socket
import time

import access_server_wire as sip
import relay


class Trunk:
    def __init__(self, access_id):
        self.access_id = access_id
        self.call_id = secrets.token_hex(12) + "@lab.invalid"

    def __enter__(self):
        self.pbx = socket.socket(type=socket.SOCK_DGRAM)
        self.trunk = socket.socket(type=socket.SOCK_DGRAM)
        try:
            self.pbx.bind((sip.HOST, sip.PBX_PORT))
            self.pbx.settimeout(5)
            self.trunk.bind(relay.SOURCE)
            self.trunk.connect(relay.KSIP)
        except Exception:
            self.close()
            raise
        return self

    def close(self):
        self.trunk.close()
        self.pbx.close()

    def __exit__(self, *_):
        self.close()

    def incoming(self, method, seq):
        packet, peer = self.pbx.recvfrom(16385)
        assert peer == (sip.HOST, 5060) and len(packet) <= 16384
        text = packet.decode("ascii")
        assert text.startswith(method + " ")
        assert sip.fields(text, "Call-ID") == [self.access_id]
        assert sip.fields(text, "CSeq") == [f"{seq} {method}"]
        assert sip.TOKEN not in text and not sip.fields(text, "Authorization")
        return text

    def exchange(self, method, seq, uri, headers, body=""):
        ip, port = relay.SOURCE
        branch = "z9hG4bK-" + secrets.token_hex(12)
        request = (f"{method} {uri} SIP/2.0\r\n"
                   f"Via: SIP/2.0/UDP {ip}:{port};branch={branch};rport\r\n"
                   f"Call-ID: {self.call_id}\r\nCSeq: {seq} {method}\r\n"
                   f"Max-Forwards: 70\r\n{headers}Content-Length: {len(body)}\r\n\r\n{body}")
        self.trunk.send(request.encode("ascii"))
        if method == "ACK":
            return
        deadline = time.monotonic() + 5
        for _ in range(10):
            self.trunk.settimeout(max(.001, deadline - time.monotonic()))
            response = self.trunk.recv(16385).decode("ascii")
            assert len(response) <= 16384 and response.startswith("SIP/2.0 ")
            assert sip.fields(response, "Call-ID") == [self.call_id]
            assert sip.fields(response, "CSeq") == [f"{seq} {method}"]
            assert f"branch={branch}" in relay.header(response, "Via").split(";")
            code = int(response[8:11])
            if 100 <= code < 200:
                continue
            assert code == 200, f"trunk {method} returned {code}"
            return response
        raise AssertionError("too many provisional responses")

    def invite(self, offer):
        request = self.incoming("INVITE", 3)
        assert request.startswith("INVITE sip:100@local.sip SIP/2.0\r\n")
        assert request.partition("\r\n\r\n")[2] == offer
        assert sip.fields(request, "Contact") == ["<sip:m-alice@127.0.0.1:5060>"]
        headers = ("From: <sip:caller@sip.lab.invalid>;tag=media\r\nTo: <sip:100@sip.lab.invalid>\r\n"
                   "Contact: <sip:caller@172.29.92.20:5061>\r\nContent-Type: application/sdp\r\n")
        answer = self.exchange("INVITE", 1, "sip:100@sip.lab.invalid", headers, offer)
        body = answer.partition("\r\n\r\n")[2]
        assert int(relay.header(answer, "Content-Length")) == len(body) > 0
        contact, = sip.fields(answer, "Contact")
        self.uri = re.search(r"<(sip:[^>]+)>", contact)[1]
        assert re.fullmatch(r"sip:(?:100@)?172\.29\.92\.11(?::5060)?(?:;transport=udp)?", self.uri, re.I)
        routes = sip.fields(answer, "Record-Route")
        assert routes and all("172.29.92.10" in route for route in routes)
        self.dialog = "".join(f"{key}: {relay.header(answer, key)}\r\n" for key in ("From", "To"))
        self.dialog += "".join(f"Route: {route}\r\n" for route in reversed(routes))
        routes = sip.fields(request, "Record-Route")
        assert routes
        extra = "".join(f"Record-Route: {route}\r\n" for route in routes)
        extra += "Contact: <sip:100@127.0.0.1:5090;transport=udp>\r\nContent-Type: application/sdp\r\n"
        self.pbx.sendto(sip.pbx_reply(request, 200, extra, body), (sip.HOST, 5060))

    def forward(self, method):
        assert method in ("ACK", "BYE")
        seq = 1 if method == "ACK" else 2
        request = self.incoming(method, seq + 2)
        assert not request.partition("\r\n\r\n")[2]
        self.exchange(method, seq, self.uri, self.dialog)
        if method == "BYE":
            self.pbx.sendto(sip.pbx_reply(request, 200), (sip.HOST, 5060))
            print("PASS both signaling dialogs closed after RTPengine browser call")
