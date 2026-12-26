"""One-call test-only WS-to-UDP ingress. No registration or general relay."""
import asyncio
import base64
import hashlib
import re
import secrets
import socket
import struct

HOST = "172.30.97.21"
CLIENT = "172.30.97.20"
SERVER = ("172.30.97.10", 5060)
LIMIT = 16384
BRANCH = "z9hG4bK-lab-" + secrets.token_hex(12)


def fields(message):
    head, sep, body = message.partition("\r\n\r\n")
    if not sep or "\x00" in message:
        raise ValueError("malformed SIP")
    lines = head.split("\r\n")
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not re.fullmatch(r"[A-Za-z0-9-]+", name) or "\r" in value or "\n" in value:
            raise ValueError("malformed header")
        headers.append((name.lower(), value.strip()))
    def one(name):
        values = [value for key, value in headers if key == name]
        if len(values) != 1:
            raise ValueError("ambiguous header")
        return values[0]
    length = one("content-length")
    if not length.isascii() or not length.isdigit() or int(length) != len(body.encode("utf8")):
        raise ValueError("invalid length")
    call_id = one("call-id")
    cseq = one("cseq").split()
    if len(cseq) != 2 or not cseq[0].isdigit() or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", call_id):
        raise ValueError("invalid transaction")
    return lines[0], headers, call_id, cseq


def frame(payload):
    size = len(payload)
    if size < 126:
        return bytes((0x81, size)) + payload
    return bytes((0x81, 126)) + struct.pack("!H", size) + payload


async def read_frame(reader):
    first, second = await reader.readexactly(2)
    if first not in (0x81, 0x88, 0x89) or not second & 0x80:
        raise ValueError("unsupported frame")
    size = second & 127
    if size == 126:
        size = struct.unpack("!H", await reader.readexactly(2))[0]
    elif size == 127:
        raise ValueError("oversized frame")
    if size > LIMIT:
        raise ValueError("oversized frame")
    mask = await reader.readexactly(4)
    payload = await reader.readexactly(size)
    return first, bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))


class Datagram(asyncio.DatagramProtocol):
    def __init__(self):
        self.writer = None
        self.call_id = None
        self.branches = {}
        self.methods = set()
        self.responses = 0
        self.answered = False
    def connection_made(self, transport):
        self.transport = transport
    def datagram_received(self, data, peer):
        if peer != SERVER or self.writer is None or len(data) > LIMIT:
            return
        try:
            text = data.decode("utf8")
            start, headers, call_id, cseq = fields(text)
            if not re.match(r"^SIP/2\.0 [1-6][0-9][0-9] ", start) or call_id != self.call_id:
                return
            line, sep, rest = text.partition("\r\n")
            via, sep, rest = rest.partition("\r\n")
            match = re.fullmatch(r"Via:\s*SIP/2\.0/UDP 172\.30\.97\.21:5061;branch=(z9hG4bK-lab-[0-9a-f]+);rport", via, re.I)
            if not sep or not match or self.branches.get(match.group(1)) != cseq:
                return
            if start.startswith("SIP/2.0 200 ") and cseq == ["1", "INVITE"]:
                self.answered = True
            self.responses += 1
            if self.responses > 128:
                self.writer.close()
                return
            self.writer.write(frame((line + "\r\n" + rest).encode()))
        except (UnicodeError, ValueError, TypeError):
            return
    def forward(self, text):
        if len(text.encode("utf8")) > LIMIT:
            raise ValueError("oversized SIP")
        start, headers, call_id, cseq = fields(text)
        match = re.fullmatch(r"(INVITE|ACK|BYE) (\S+) SIP/2\.0", start)
        if not match or cseq[1] != match.group(1):
            raise ValueError("unsupported method")
        method, uri = match.groups()
        if method in self.methods or len(self.methods) >= 3:
            raise ValueError("duplicate method")
        body = text.split("\r\n\r\n", 1)[1]
        if method == "INVITE":
            content_types = [value for name, value in headers if name == "content-type"]
            contacts = [value for name, value in headers if name == "contact"]
            if not body or content_types != ["application/sdp"] or contacts != ["<sip:caller@browser.invalid;transport=ws>"]:
                raise ValueError("invalid initial media request")
            if any(name in ("route", "record-route", "path") for name, _ in headers):
                raise ValueError("initial routing headers not permitted")
            if self.call_id is not None or uri != "sip:100@sip.lab.invalid" or cseq[0] != "1":
                raise ValueError("unsupported target")
        elif (self.call_id != call_id or uri != "sip:100@172.30.97.11:5060"
              or cseq[0] != ("1" if method == "ACK" else "2")):
            raise ValueError("unknown call or destination")
        if method != "INVITE" and body:
            raise ValueError("dialog bodies not permitted")
        if method == "ACK" and not self.answered:
            raise ValueError("dialog not answered")
        if method == "BYE" and "ACK" not in self.methods:
            raise ValueError("dialog not acknowledged")
        if method != "INVITE":
            routes = [value for name, value in headers if name == "route"]
            if routes != ["<sip:172.30.97.10:5060;lr>"]:
                raise ValueError("unsupported route")
        if any(name in ("authorization", "proxy-authorization", "x-authorization-jwt") for name, _ in headers):
            raise ValueError("credentials not permitted")
        via = [value for name, value in headers if name == "via"]
        if len(via) != 1 or not re.fullmatch(r"SIP/2\.0/WS browser\.invalid;branch=z9hG4bK-[0-9a-f]+;rport", via[0]):
            raise ValueError("invalid browser Via")
        branch = BRANCH if method == "INVITE" else "z9hG4bK-lab-" + secrets.token_hex(12)
        first, rest = text.split("\r\n", 1)
        out = f"{first}\r\nVia: SIP/2.0/UDP {HOST}:5061;branch={branch};rport\r\n{rest}".encode()
        if len(out) > LIMIT:
            raise ValueError("oversized SIP")
        if method == "INVITE":
            self.call_id = call_id
        self.methods.add(method)
        self.branches[branch] = cseq
        self.transport.sendto(out, SERVER)


async def serve(reader, writer, gateway):
    owned = False
    try:
        if writer.get_extra_info("peername")[0] != CLIENT or gateway.writer is not None:
            return
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        if len(head) > 8192:
            return
        lines = head.decode("ascii").split("\r\n")
        if lines[0] != "GET /ws HTTP/1.1":
            return
        headers = {}
        for line in lines[1:]:
            if not line:
                continue
            name, sep, value = line.partition(":")
            if not sep or name.lower() in headers:
                return
            headers[name.lower()] = value.strip()
        key = headers.get("sec-websocket-key", "")
        if (headers.get("upgrade", "").lower() != "websocket" or
            "upgrade" not in headers.get("connection", "").lower() or
            headers.get("sec-websocket-version") != "13" or
            headers.get("sec-websocket-protocol") != "sip" or
            headers.get("origin") != "http://127.0.0.1:3000" or
            len(base64.b64decode(key, validate=True)) != 16):
            return
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: sip\r\n\r\n").encode())
        await writer.drain()
        gateway.writer = writer
        owned = True
        while True:
            kind, payload = await asyncio.wait_for(read_frame(reader), 30)
            if kind == 0x88:
                return
            if kind == 0x89:
                writer.write(bytes((0x8a, len(payload))) + payload)
                await writer.drain()
            else:
                gateway.forward(payload.decode("utf8"))
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeError, ValueError, OSError):
        pass
    finally:
        if owned and gateway.writer is writer:
            gateway.writer = None
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def main():
    loop = asyncio.get_running_loop()
    transport, gateway = await loop.create_datagram_endpoint(Datagram, local_addr=(HOST, 5061))
    server = await asyncio.start_server(lambda reader, writer: serve(reader, writer, gateway), HOST, 8080, limit=8192)
    print("READY bounded single-call WS/UDP ingress", flush=True)
    try:
        async with server:
            await server.serve_forever()
    finally:
        transport.close()


if __name__ == "__main__":
    asyncio.run(main())