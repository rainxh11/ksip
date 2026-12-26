import socket, struct

def name(s):
    return b''.join(bytes([len(x)]) + x.encode() for x in s.split('.')) + b'\0'

def respond(data):
    if len(data) < 17: return None
    ident, flags, qd, an, ns, ar = struct.unpack_from('!HHHHHH', data)
    if flags & 0x8000 or qd != 1 or an or ns or ar: return None
    p, labels = 12, []
    while p < len(data) and data[p]:
        n = data[p]; p += 1
        if n > 63 or p + n > len(data): return None
        labels.append(data[p:p+n].decode('ascii').lower()); p += n
    p += 1
    if p + 4 != len(data): return None
    typ, cls = struct.unpack_from('!HH', data, p)
    host = '.'.join(labels); record = None
    mapping = {'_sip._udp.a.lab.invalid': 'a-node.lab.invalid', '_sip._udp.b.lab.invalid': 'b-node.lab.invalid'}
    addresses = {'a-node.lab.invalid': '172.29.95.11', 'b-node.lab.invalid': '172.29.95.12'}
    if cls != 1: return None
    if typ == 33 and host in mapping: record = struct.pack('!HHH', 0, 0, 5060) + name(mapping[host])
    if typ == 1 and host in addresses: record = socket.inet_aton(addresses[host])
    known = host in mapping or host in addresses
    out = struct.pack('!HHHHHH', ident, 0x8400 | (0 if known else 3), 1, int(record is not None), 0, 0) + data[12:]
    if record is not None: out += b'\xc0\x0c' + struct.pack('!HHIH', typ, 1, 5, len(record)) + record
    return out

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('0.0.0.0', 5353))
    while True:
        data, peer = sock.recvfrom(4096)
        try:
            result = respond(data)
            if result: sock.sendto(result, peer)
        except (UnicodeError, ValueError, struct.error): pass

