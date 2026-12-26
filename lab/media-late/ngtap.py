"""Observe actual KSIP NG request/reply metadata, never SDP or packet data."""
import json
import socket
import struct
import time

raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.bind(('eth0', 0))
raw.settimeout(.2)
out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
pending = {}
fragments = {}
last_ready = 0


def packet(data, src, dst):
    if len(data) < 8:
        return
    source, dest, length = struct.unpack_from('!HHH', data)
    if 2223 not in (source, dest) or length < 8 or length > len(data):
        return
    try:
        cookie, body = data[8:length].split(b' ', 1)
        value = json.loads(body)
        if src == '172.29.97.10' and dst == '172.29.97.13':
            command = value.get('command')
            branch = value.get('via-branch')
            if command in ('offer', 'answer', 'delete'):
                if len(pending) >= 32:
                    pending.clear()
                pending[cookie] = (command, branch, isinstance(value.get('call-id'), str) and value.get('call-id', '').startswith('late-') and branch is None,
                                   'to-tag' in value)
        elif src == '172.29.97.13' and dst == '172.29.97.10' and cookie in pending:
            command, branch, isolated, tagged = pending.pop(cookie)
            result = value.get('result')
            if result in ('ok', 'error'):
                out.sendto(json.dumps({'command': command, 'branch': branch, 'result': result,
                                       'isolated': isolated, 'tagged': tagged}).encode(), ('172.29.97.20', 19002))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return


while True:
    now = time.monotonic()
    if now - last_ready >= .3:
        out.sendto(b'{"ready":true}', ('172.29.97.20', 19002))
        last_ready = now
    try:
        frame = raw.recv(65535)
    except socket.timeout:
        continue
    if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[14] >> 4 != 4:
        continue
    ihl = (frame[14] & 15) * 4
    if ihl < 20 or frame[23] != 17 or len(frame) < 14 + ihl:
        continue
    src = socket.inet_ntoa(frame[26:30])
    dst = socket.inet_ntoa(frame[30:34])
    if (src, dst) not in (('172.29.97.10', '172.29.97.13'), ('172.29.97.13', '172.29.97.10')):
        continue
    total = struct.unpack_from('!H', frame, 16)[0]
    if total < ihl or len(frame) < 14 + total:
        continue
    flags = struct.unpack_from('!H', frame, 20)[0]
    offset, more = (flags & 0x1fff) * 8, bool(flags & 0x2000)
    data = frame[14 + ihl:14 + total]
    if not offset and not more:
        packet(data, src, dst)
        continue
    key = (src, dst, struct.unpack_from('!H', frame, 18)[0])
    parts, end, created = fragments.get(key, ({}, None, now))
    if now - created > 5 or offset in parts or sum(map(len, parts.values())) + len(data) > 16384:
        fragments.pop(key, None)
        continue
    parts[offset] = data
    if not more:
        end = offset + len(data)
    fragments[key] = (parts, end, created)
    if len(fragments) > 16:
        fragments.clear()
        continue
    if end is not None:
        result = bytearray()
        for position, part in sorted(parts.items()):
            if position != len(result):
                break
            result.extend(part)
        if len(result) == end:
            del fragments[key]
            packet(bytes(result), src, dst)
