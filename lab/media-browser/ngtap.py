"""Sanitized one-call NG reply inventory; never emit raw SDP or credentials."""
import json
import re
import signal
import socket
import struct
import sys
import time

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.bind(("eth0", 0))
raw.settimeout(.2)
notify = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
pending = {}
commands = {}
last_ready = 0.0


def inventory(sdp):
    result = []
    for line in sdp.split("\r\n"):
        if line.startswith("o="):
            parts = line[2:].split()
            if len(parts) == 6:
                result.append({"field": "origin", "address": parts[5]})
        elif line.startswith("c=IN IP4 "):
            result.append({"field": "connection", "address": line[9:]})
        elif line.startswith("m=audio "):
            parts = line[8:].split()
            result.append({"field": "audio", "port": parts[0], "protocol": parts[1], "payloads": parts[2:]})
        elif line.startswith("a=rtcp:"):
            parts = line[7:].split()
            if parts and parts[0].isdigit():
                result.append({"field": "rtcp", "port": parts[0]})
        elif line.startswith("a=rtpmap:"):
            value = line[9:]
            if value in ("0 PCMU/8000", "8 PCMA/8000"):
                result.append({"field": "rtpmap", "value": value})
            else:
                result.append({"field": "rtpmap", "value": "other"})
        elif line.startswith("a=candidate:"):
            parts = line[12:].split()
            if len(parts) >= 8:
                result.append({"field": "candidate", "component": parts[1], "transport": parts[2],
                               "address": parts[4], "port": parts[5], "type": parts[7], "extensions": [name for name in parts[8::2] if name in ("generation", "network-id", "tcptype")]})
        elif line.startswith("a="):
            result.append({"field": "attribute", "name": line[2:].split(":", 1)[0]})
        elif len(line) >= 2 and line[1] == "=":
            result.append({"field": "sdp-line", "name": line[0]})
    return result


def packet(data, src, dst):
    if len(data) < 8:
        return
    source_port, dest_port, length = struct.unpack_from("!HHH", data)
    if length < 8 or length > len(data) or 2223 not in (source_port, dest_port):
        return
    try:
        cookie, body = data[8:length].split(b" ", 1)
        value = json.loads(body)
        if src == "172.30.97.10" and dst == "172.30.97.12" and value.get("command") in ("offer", "answer"):
            commands[cookie] = value["command"]
        elif src == "172.30.97.12" and dst == "172.30.97.10" and cookie in commands:
            command = commands.pop(cookie)
            summary = {"result": value.get("result"), "keys": sorted(value.keys())}
            if isinstance(value.get("sdp"), str):
                summary["sdp_inventory"] = inventory(value["sdp"])
            print("NG_" + command.upper() + "_REPLY", json.dumps(summary, separators=(",", ":")), flush=True)
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return


while True:
    now = time.monotonic()
    if now - last_ready >= .3:
        notify.sendto(b'{"tap_ready":true}', ("172.30.97.20", 19002))
        last_ready = now
    try:
        frame = raw.recv(65535)
    except socket.timeout:
        continue
    if len(frame) < 34 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        continue
    ihl = (frame[14] & 15) * 4
    if ihl < 20 or frame[23] != 17 or len(frame) < 14 + ihl:
        continue
    src = socket.inet_ntoa(frame[26:30])
    dst = socket.inet_ntoa(frame[30:34])
    if (src, dst) not in (("172.30.97.10", "172.30.97.12"), ("172.30.97.12", "172.30.97.10")):
        continue
    total = struct.unpack_from("!H", frame, 16)[0]
    if total < ihl or len(frame) < 14 + total:
        continue
    flags = struct.unpack_from("!H", frame, 20)[0]
    offset = (flags & 0x1fff) * 8
    more = bool(flags & 0x2000)
    data = frame[14 + ihl:14 + total]
    if not offset and not more:
        packet(data, src, dst)
        continue
    ident = struct.unpack_from("!H", frame, 18)[0]
    key = (src, dst, ident)
    parts, end, created = pending.get(key, ({}, None, now))
    if now - created > 5 or offset in parts or sum(map(len, parts.values())) + len(data) > 16384:
        pending.pop(key, None)
        continue
    parts[offset] = data
    if not more:
        end = offset + len(data)
    pending[key] = (parts, end, created)
    if len(pending) > 16:
        pending.clear()
        continue
    if end is not None:
        assembled = bytearray()
        for position, part in sorted(parts.items()):
            if position != len(assembled):
                break
            assembled.extend(part)
        if len(assembled) == end:
            del pending[key]
            packet(bytes(assembled), src, dst)
