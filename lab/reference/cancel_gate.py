"""Validate the CANCEL scenario on each observed network leg independently."""
import re
import socket
import struct
import sys
from pathlib import Path

PROXY = '172.29.84.10'
PEER = '172.29.84.11'


def field(message, name):
    found = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', message)
    if not found:
        raise ValueError(f'missing {name}')
    return found.group(1).strip()


def branch(message):
    found = re.search(r'(?i)(?:^|;)\s*branch=([^;\s,]+)', field(message, 'Via'))
    if not found:
        raise ValueError('missing Via branch')
    return found.group(1)


def event(message):
    first = message.splitlines()[0]
    cseq = field(message, 'CSeq').split()
    if len(cseq) != 2 or not cseq[0].isdigit():
        raise ValueError('invalid CSeq')
    match = re.fullmatch(r'SIP/2\.0 (\d{3}) .+', first)
    if match:
        return (cseq[1], int(match.group(1)))
    method = first.split(' ', 1)[0]
    if method != cseq[1]:
        raise ValueError('request and CSeq method mismatch')
    return (method, None)


def capture(path):
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError('missing pcap header')
    magic = data[:4]
    order = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    if magic not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        raise ValueError('unsupported pcap format')
    link = struct.unpack_from(order + 'I', data, 20)[0]
    offset = 24
    ipstart = {1: 14, 113: 16, 276: 20}.get(link)
    if ipstart is None:
        raise ValueError(f'unsupported pcap link {link}')
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError('truncated pcap record')
        _, _, length, _ = struct.unpack_from(order + 'IIII', data, offset)
        offset += 16
        frame = data[offset:offset + length]
        if len(frame) != length:
            raise ValueError('truncated pcap frame')
        offset += length
        if len(frame) < ipstart + 28 or frame[ipstart] >> 4 != 4 or frame[ipstart + 9] != 17:
            continue
        ihl = (frame[ipstart] & 15) * 4
        if ihl < 20 or len(frame) < ipstart + ihl + 8:
            raise ValueError('invalid IPv4 UDP frame')
        src = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        dst = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        yield src, dst, frame[ipstart + ihl + 8:].decode('ascii')


def validate(client_packets, packets):
    if not client_packets:
        raise ValueError('empty client trace')
    callid = field(client_packets[0], 'Call-ID')
    cseq_number = field(client_packets[0], 'CSeq').split()[0]
    client_branch = branch(client_packets[0])
    client_events = []
    invite_final_seen = False
    for message in client_packets:
        if field(message, 'Call-ID') != callid or field(message, 'CSeq').split()[0] != cseq_number or branch(message) != client_branch:
            raise ValueError('client transaction identity mismatch')
        e = event(message)
        if e not in {('INVITE', 100), ('INVITE', 180), ('CANCEL', 200), ('INVITE', 487)}:
            raise ValueError(f'unexpected client response {e}')
        if e == ('INVITE', 180) and invite_final_seen:
            raise ValueError('client provisional after INVITE final')
        if e == ('INVITE', 487):
            invite_final_seen = True
        if e not in client_events:
            client_events.append(e)
    if ('CANCEL', 200) not in client_events or ('INVITE', 487) not in client_events:
        raise ValueError('missing client CANCEL 200 or INVITE 487')
    if ('INVITE', 180) in client_events and client_events.index(('INVITE', 180)) > client_events.index(('INVITE', 487)):
        raise ValueError('client provisional after INVITE final')
    filtered = []
    for src, dst, message in packets:
        if (src, dst) not in {(PROXY, PEER), (PEER, PROXY)}:
            continue
        if field(message, 'Call-ID') != callid:
            continue
        if field(message, 'CSeq').split()[0] != cseq_number:
            raise ValueError('downstream CSeq mismatch')
        filtered.append((src, event(message), branch(message)))
    if not filtered:
        raise ValueError('missing downstream packets')
    branches = {b for _, _, b in filtered}
    if len(branches) != 1:
        raise ValueError('downstream transaction branch mismatch')
    required = [(PROXY, ('INVITE', None)), (PEER, ('INVITE', 180)),
                (PROXY, ('CANCEL', None)), (PEER, ('CANCEL', 200)),
                (PEER, ('INVITE', 487)), (PROXY, ('ACK', None))]
    pos = 0
    for src, evt, _ in filtered:
        current = (src, evt)
        if pos < len(required) and current == required[pos]:
            pos += 1
        elif current in required[:pos]:
            if current == required[0] and pos > 1:
                raise ValueError('INVITE retransmitted after provisional')
        else:
            raise ValueError(f'unexpected or out-of-order downstream event {evt}')
    if pos != len(required):
        raise ValueError(f'missing downstream event {required[pos][1]}')
    return client_events, [(src, *e) for src, e, _ in filtered]


def validate_client_wire(client_packets, packets):
    callid = field(client_packets[0], 'Call-ID')
    client_branch = branch(client_packets[0])
    number = field(client_packets[0], 'CSeq').split()[0]
    events = []
    for src, dst, message in packets:
        if (src, dst) not in {(PROXY, '172.29.84.20'), ('172.29.84.20', PROXY)}:
            continue
        if field(message, 'Call-ID') != callid:
            continue
        if branch(message) != client_branch or field(message, 'CSeq').split()[0] != number:
            raise ValueError('caller-side transaction identity mismatch')
        item = (src, event(message))
        permitted = {('172.29.84.20', ('INVITE', None)), ('172.29.84.20', ('CANCEL', None)),
                     ('172.29.84.20', ('ACK', None)), (PROXY, ('INVITE', 100)),
                     (PROXY, ('INVITE', 180)), (PROXY, ('CANCEL', 200)), (PROXY, ('INVITE', 487))}
        if item not in permitted:
            raise ValueError(f'unexpected caller-side event {item}')
        events.append(item)
    def first(item):
        try:
            return events.index(item)
        except ValueError:
            raise ValueError(f'missing caller-side event {item}') from None
    invite = first(('172.29.84.20', ('INVITE', None)))
    cancel = first(('172.29.84.20', ('CANCEL', None)))
    ok = first((PROXY, ('CANCEL', 200)))
    final = first((PROXY, ('INVITE', 487)))
    ack = first(('172.29.84.20', ('ACK', None)))
    if not (invite < cancel < ok and cancel < final < ack):
        raise ValueError('caller-side CANCEL, final or ACK order invalid')
    for index, item in enumerate(events):
        if item == (PROXY, ('INVITE', 180)) and index > final:
            raise ValueError('caller-side provisional after INVITE final')
    return events

def main(root):
    for side in ('kamailio', 'ksip'):
        directory = root / side
        client = (directory / 'cancel-client.log').read_text().split('\n---\n')
        events, downstream = validate(client, capture(directory / 'upstream.pcap'))
        wire = validate_client_wire(client, capture(directory / 'client.pcap'))
        print(f'{side} client={events} caller_wire={wire} downstream={downstream}', flush=True)
        print(f'PASS {side} CANCEL transaction reconstruction', flush=True)


if __name__ == '__main__':
    try:
        main(Path('/artifacts'))
    except (ValueError, OSError, UnicodeError) as exc:
        print(f'FAIL CANCEL transaction reconstruction: {exc}', file=sys.stderr)
        sys.exit(1)
