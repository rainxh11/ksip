"""Small synthetic authoritative DNS server; fixed records, no recursion."""
import os
import socket
import struct

TARGET = os.environ.get('DNS_TARGET', '172.29.93.11')
TTL = 15


def wire_name(name):
    return b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'


def answer(data):
    if len(data) < 17:
        return None
    ident, flags, questions, answers, authority, additional = struct.unpack_from('!HHHHHH', data)
    if flags & 0x8000 or questions != 1 or answers or authority or additional:
        return None
    pos, labels = 12, []
    while pos < len(data) and data[pos]:
        size = data[pos]
        pos += 1
        if size > 63 or pos + size > len(data):
            return None
        labels.append(data[pos:pos + size].decode('ascii').lower())
        pos += size
    pos += 1
    if pos + 4 != len(data):
        return None
    qtype, qclass = struct.unpack_from('!HH', data, pos)
    name = '.'.join(labels)
    if qclass != 1:
        return None
    record = None
    if name == '_sip._udp.asterisk-a.invalid' and qtype == 33:
        record = struct.pack('!HHH', 0, 0, 5060) + wire_name('node.lab.invalid')
    elif name == 'node.lab.invalid' and qtype == 1:
        record = socket.inet_aton(TARGET)
    known = name in ('_sip._udp.asterisk-a.invalid', 'node.lab.invalid')
    response_flags = 0x8400 | (0 if known else 3)
    result = struct.pack('!HHHHHH', ident, response_flags, 1, int(record is not None), 0, 0) + data[12:]
    if record is not None:
        result += b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, TTL, len(record)) + record
    print(f'{name} type={qtype} answer={record is not None}', flush=True)
    return result


with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind(('0.0.0.0', 5353))
    while True:
        packet, peer = server.recvfrom(4096)
        try:
            response = answer(packet)
            if response:
                server.sendto(response, peer)
        except (UnicodeError, ValueError, struct.error):
            continue
