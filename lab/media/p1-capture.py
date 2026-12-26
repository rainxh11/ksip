"""Synthetic SIP metadata tap in the Asterisk network namespace, no disk captures."""
import json
import re
import signal
import socket
import struct
import sys
import time

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
OUT = ("172.30.96.20", 19001)
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.bind(("eth0", 0))
raw.settimeout(.2)
notify = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
last_ready = 0.0
while True:
    now = time.monotonic()
    if now - last_ready >= .2:
        notify.sendto(b'{"ready":true}', OUT)
        last_ready = now
    try:
        frame = raw.recv(65535)
    except socket.timeout:
        continue
    if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        continue
    ihl = (frame[14] & 15) * 4
    if ihl < 20 or frame[23] != 17 or len(frame) < 14 + ihl + 8:
        continue
    src = socket.inet_ntoa(frame[26:30])
    dst = socket.inet_ntoa(frame[30:34])
    if (src, dst) not in (("172.30.96.10", "172.30.96.11"), ("172.30.96.11", "172.30.96.10")):
        continue
    off = 14 + ihl
    sport, dport, length = struct.unpack_from("!HHH", frame, off)
    if 5060 not in (sport, dport) or length < 8 or len(frame) < off + length:
        continue
    try:
        text = frame[off + 8:off + length].decode("ascii")
    except UnicodeDecodeError:
        continue
    first = text.split("\r\n", 1)[0]
    cid = re.search(r"(?im)^Call-ID:\s*([^\r\n]+)", text)
    cseq = re.search(r"(?im)^CSeq:\s*([^\r\n]+)", text)
    if not cid or not cseq:
        continue
    sdp = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else ""
    address = re.search(r"(?m)^c=IN IP4 ([^\r\n ]+)", sdp)
    port = re.search(r"(?m)^m=audio (\d+) RTP/AVP 0", sdp)
    relay_offer = bool(address and port and address.group(1) == "172.30.96.12" and 30000 <= int(port.group(1)) <= 30100)
    event = {"src": src, "dst": dst, "start": first, "call_id": cid.group(1).strip(), "cseq": cseq.group(1).strip(), "relay_offer": relay_offer}
    notify.sendto(json.dumps(event, separators=(",", ":")).encode(), OUT)