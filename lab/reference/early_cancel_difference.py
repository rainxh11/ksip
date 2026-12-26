"""Diagnose one bounded early-CANCEL difference; never waive compare.py.

Exit zero means that the exact known difference was reconstructed, not that
the strict differential passed or that either server is generally conformant.
Both captures must originate from the same host clock. This deliberately
accepts only the small synthetic reference-lab fixture, not arbitrary SIP.
"""
import json
import math
import re
import socket
import struct
import sys
from pathlib import Path

import cancel_gate
import provisional_gate

CALLER, PROXY, PEER = provisional_gate.CALLER, cancel_gate.PROXY, cancel_gate.PEER
SIDES = ('kamailio', 'ksip')
SCENARIOS = ('retransmit', 'cancel', 'race', 'timeout')
MAX_FILE = 32 * 1024 * 1024
MAX_LOG = 2 * 1024 * 1024
MAX_PACKETS = 4096
MAX_TRANSACTION_SECONDS = 10
MAX_DELAY = provisional_gate.MAX_FORWARD_DELAY
EXPECTED = {
    'retransmit': [('INVITE', 486)],
    'race': [('CANCEL', 200), ('INVITE', 200), ('BYE', 200)],
    'timeout': [('INVITE', 408)],
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def bounded_read(path, limit):
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f'{path.name}: input exceeds bound')
    return data


def message(raw):
    """Parse this ASCII, zero-body fixture without ambiguous singleton fields."""
    require(0 < len(raw) <= 65535, 'SIP message size outside bound')
    raw.encode('ascii')
    text = raw.replace('\r\n', '\n')
    require('\r' not in text and all(32 <= ord(c) < 127 or c in '\n\t' for c in text),
            'invalid SIP line framing or control character')
    require('\n\n' in text, 'missing SIP header terminator')
    head, body = text.split('\n\n', 1)
    lines = head.split('\n')
    require(len(lines) <= 128 and all(len(line) <= 4096 for line in lines),
            'SIP header limits exceeded')
    headers = {}
    for line in lines[1:]:
        found = re.fullmatch(r'([A-Za-z0-9-]+):[ \t]*([^\n]*)', line)
        require(found is not None, 'malformed SIP header')
        name, value = found.group(1).lower(), found.group(2).strip()
        require(value and all(ord(c) >= 32 or c == '\t' for c in value),
                'empty or invalid SIP header value')
        require(name not in headers or name in ('via', 'record-route', 'route'),
                f'duplicate SIP singleton {name}')
        headers.setdefault(name, []).append(value)
    for name in ('via', 'from', 'to', 'call-id', 'cseq', 'content-length'):
        require(name in headers, f'missing SIP {name}')
    length = headers['content-length'][0]
    require(length.isascii() and length.isdecimal() and int(length) == len(body),
            'SIP Content-Length mismatch')
    require(not body, 'unexpected SIP fixture body')
    cseq = re.fullmatch(r'([0-9]{1,10}) ([A-Z]+)', headers['cseq'][0])
    require(cseq is not None and int(cseq.group(1)) < 2 ** 31, 'invalid SIP CSeq')
    status = re.fullmatch(r'SIP/2\.0 ([1-6][0-9]{2}) [^\n]+', lines[0])
    request = re.fullmatch(r'([A-Z]+) (sips?:[^\s]+) SIP/2\.0', lines[0])
    require(status is not None or request is not None, 'invalid SIP start line')
    require(request is None or request.group(1) == cseq.group(2),
            'request and CSeq method mismatch')
    via = re.match(r'SIP/2\.0/UDP ([^;,\s]+)', headers['via'][0])
    require(via is not None, 'invalid fixture Via transport or sent-by')
    top = headers['via'][0].split(',', 1)[0]
    branches = re.findall(r'(?:^|;)\s*branch=([^;\s,]+)', top, re.IGNORECASE)
    require(len(branches) == 1 and branches[0].startswith('z9hG4bK'),
            'invalid or duplicate top Via branch')
    # Existing wire gates split SIP bodies at CRLF CRLF. Canonicalize logs
    # and captures identically while retaining that wire framing.
    return {'text': text.replace('\n', '\r\n'), 'headers': headers, 'call': headers['call-id'][0],
            'number': int(cseq.group(1)), 'branch': branches[0], 'sentby': via.group(1),
            'event': (cseq.group(2), int(status.group(1)) if status else None),
            'uri': request.group(2) if request else None}


def value(msg, name):
    values = msg['headers'].get(name.lower(), [])
    require(len(values) == 1, f'missing or duplicate {name}')
    return values[0]


def to_identity(msg):
    found = re.fullmatch(r'(<sips?:[^>\s]+>)(?:;tag=([A-Za-z0-9_.!%*+`\x27~-]+))?',
                         value(msg, 'To'))
    require(found is not None, 'invalid fixture To identity')
    return found.groups()


def read_log(path):
    text = bounded_read(path, MAX_LOG).decode('ascii').replace('\r\n', '\n')
    packets = text.split('\n---\n')
    require(0 < len(packets) <= MAX_PACKETS, 'client log packet bound exceeded')
    parsed = [message(packet) for packet in packets]
    require(all(msg['event'][1] is not None for msg in parsed), 'request in response log')
    return parsed


def normalized(messages):
    """The compare.py algorithm: ordered unique method/status pairs except 100."""
    result = []
    for msg in messages:
        evt = msg['event']
        if evt[1] != 100 and evt not in result:
            result.append(evt)
    return result


def capture(path):
    """Bounded PCAP reader with framing and timestamps checked before gate reuse."""
    data = bounded_read(path, MAX_FILE)
    formats = {b'\xd4\xc3\xb2\xa1': ('<', 1_000_000),
               b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
               b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000),
               b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000)}
    require(len(data) >= 24 and data[:4] in formats, 'invalid pcap header')
    order, resolution = formats[data[:4]]
    major, minor, _, _, snaplen, link = struct.unpack_from(order + 'HHIIII', data, 4)
    require((major, minor) == (2, 4) and 0 < snaplen <= MAX_FILE, 'invalid pcap version or snaplen')
    ipstart = {1: 14, 113: 16, 276: 20}.get(link)
    require(ipstart is not None, 'unsupported pcap link')
    offset, previous, records = 24, -1, 0
    packets = []
    while offset < len(data):
        require(offset + 16 <= len(data), 'truncated pcap record')
        seconds, fraction, length, original = struct.unpack_from(order + 'IIII', data, offset)
        offset += 16
        records += 1
        require(records <= MAX_PACKETS, 'pcap packet bound exceeded')
        require(fraction < resolution, 'invalid pcap timestamp fraction')
        timestamp = seconds + fraction / resolution
        require(timestamp >= previous, 'pcap timestamps out of order')
        previous = timestamp
        require(0 < length == original <= snaplen and offset + length <= len(data),
                'truncated or invalid pcap frame length')
        frame = data[offset:offset + length]
        offset += length
        require(len(frame) >= ipstart + 20, 'truncated network header')
        protocol = frame[12:14] if link == 1 else frame[14:16] if link == 113 else frame[:2]
        require(protocol == b'\x08\x00', 'unexpected non-IPv4 capture packet')
        require(frame[ipstart] >> 4 == 4, 'invalid IPv4 version')
        ihl = (frame[ipstart] & 15) * 4
        total = struct.unpack_from('!H', frame, ipstart + 2)[0]
        fragment = struct.unpack_from('!H', frame, ipstart + 6)[0]
        require(ihl >= 20 and total >= ihl + 8 and ipstart + total <= len(frame),
                'invalid IPv4 packet length')
        require(frame[ipstart + 9] == 17 and fragment & 0x3fff == 0,
                'unexpected non-UDP or fragmented packet')
        udp = ipstart + ihl
        sport, dport, udp_length = struct.unpack_from('!HHH', frame, udp)
        require(udp_length == total - ihl and udp_length >= 8,
                'invalid UDP datagram length')
        require(5060 in (sport, dport), 'unexpected non-SIP UDP packet')
        src = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        dst = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        msg = message(frame[udp + 8:ipstart + total].decode('ascii'))
        packets.append((timestamp, src, dst, msg))
    require(packets, 'empty pcap')
    return packets


def result_rows(path):
    def unique(pairs):
        result = {}
        for key, item in pairs:
            require(key not in result, 'duplicate results JSON field')
            result[key] = item
        return result
    rows = json.loads(bounded_read(path, MAX_LOG), object_pairs_hook=unique)
    require(isinstance(rows, list) and len(rows) == 5, 'expected exactly five probe results')
    names = set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == {'name', 'seconds', 'error'},
                'malformed probe result')
        require(isinstance(row['name'], str) and row['name'] not in names,
                'duplicate or invalid probe result name')
        names.add(row['name'])
        require(row['error'] is None, 'probe reported failure')
        seconds = row['seconds']
        require(type(seconds) in (int, float) and math.isfinite(seconds) and 0 <= seconds <= 120,
                'invalid probe result duration')
    require(names == {'ready', *SCENARIOS}, 'missing or unexpected probe result')


def validate_side(side, log, callers, upstream):
    callid = log[0]['call']
    caller = [row for row in callers if row[3]['call'] == callid]
    peer = [row for row in upstream if row[3]['call'] == callid]
    require(caller and peer, 'missing CANCEL transaction capture')
    require(all(row[1:3] in ((CALLER, PROXY), (PROXY, CALLER)) for row in caller),
            'unexpected caller leg')
    require(all(row[1:3] in ((PROXY, PEER), (PEER, PROXY)) for row in peer),
            'unexpected peer leg')
    client_text = [msg['text'] for msg in log]
    wire = lambda rows: [(src, dst, msg['text']) for _, src, dst, msg in rows]
    cancel_gate.validate(client_text, wire(peer))
    cancel_gate.validate_client_wire(client_text, wire(caller))
    events = lambda rows: [(src, msg['event']) for _, src, _, msg in rows]
    caller_shape = [(CALLER, ('INVITE', None)), (PROXY, ('INVITE', 100)),
                    (CALLER, ('CANCEL', None)), (PROXY, ('CANCEL', 200))]
    if side == 'ksip':
        caller_shape.append((PROXY, ('INVITE', 180)))
    caller_shape += [(PROXY, ('INVITE', 487)), (CALLER, ('ACK', None))]
    require(events(caller) == caller_shape, 'unexpected or repeated caller CANCEL event')
    n_invites = 0
    peer_events = events(peer)
    while n_invites < len(peer) and peer_events[n_invites] == (PROXY, ('INVITE', None)):
        n_invites += 1
    require(1 <= n_invites <= 8, 'downstream INVITE count outside bound')
    require(events(peer[n_invites:]) == [(PEER, ('INVITE', 180)), (PROXY, ('CANCEL', None)),
                                       (PEER, ('CANCEL', 200)), (PEER, ('INVITE', 487)),
                                       (PROXY, ('ACK', None))],
            'unexpected or repeated peer CANCEL event')
    observed = [msg['text'] for _, src, _, msg in caller if src == PROXY]
    require(client_text == observed, 'client log and captured responses disagree')
    initial, downstream = caller[0][3], peer[0][3]
    require(initial['branch'] != downstream['branch'], 'proxy did not create its own branch')
    initial_to, initial_tag = to_identity(initial)
    require(initial_tag is None, 'initial INVITE already tagged')
    require(re.search(r';tag=[^;\s]+$', value(initial, 'From')) is not None,
            'missing caller From tag')
    for rows, origin in ((caller, initial), (peer, downstream)):
        for _, _, _, msg in rows:
            require((msg['number'], msg['branch'], msg['sentby']) ==
                    (initial['number'], origin['branch'], origin['sentby']),
                    'transaction number, branch or sent-by mismatch')
            require(value(msg, 'From') == value(initial, 'From') and to_identity(msg)[0] == initial_to,
                    'transaction From or To identity mismatch')
            if msg['uri'] is not None:
                require(msg['uri'] == origin['uri'], 'CANCEL/ACK request URI mismatch')
            if msg['event'] in (('INVITE', None), ('CANCEL', None), ('INVITE', 100)):
                require(to_identity(msg)[1] is None, 'unexpected request/100 To tag')
            else:
                require(to_identity(msg)[1] is not None, 'missing response/ACK To tag')
    for _, _, _, msg in peer[:n_invites]:
        require(msg['text'] == downstream['text'], 'changed retransmitted INVITE')
    branches = {initial['branch'], downstream['branch']}
    require(not any(msg['call'] != callid and msg['branch'] in branches
                    for _, _, _, msg in callers + upstream), 'foreign Call-ID on CANCEL branch')
    ring, cancel, ok, final, ack = peer[n_invites:]
    for row in (ok, final, ack, caller[-2], caller[-1]):
        require(value(row[3], 'To') == value(ring[3], 'To'), 'peer dialog tag mismatch')
    require(value(ring[3], 'Contact') == f'<sip:100@{PEER}:5060>',
            'unexpected peer 180 Contact')
    require(value(final[3], 'To') == value(caller[-2][3], 'To'), 'forwarded final mismatch')
    start, caller_cancel, caller_ok = caller[0][0], caller[2][0], caller[3][0]
    require(start <= peer[0][0] < caller_cancel < caller_ok < ring[0] < cancel[0] < ok[0]
            < final[0] <= caller[-2][0] < caller[-1][0] and final[0] < ack[0],
            'cross-leg early-CANCEL packet ordering invalid')
    require(max(row[0] for row in caller + peer) - start <= MAX_TRANSACTION_SECONDS,
            'CANCEL transaction duration exceeds local bound')
    for delay in (peer[0][0] - start, cancel[0] - ring[0], caller[-2][0] - final[0],
                  ack[0] - final[0], caller[-1][0] - caller[-2][0]):
        require(0 <= delay <= MAX_DELAY, 'CANCEL relay/ACK delay exceeds local bound')
    if side == 'ksip':
        timed = lambda rows: [(t, src, dst, msg['text']) for t, src, dst, msg in rows]
        return provisional_gate.validate(timed(caller), timed(peer), callid)
    return None


def diagnose(root):
    logs = {}
    for side in SIDES:
        result_rows(root / side / 'results.json')
        logs[side] = {name: read_log(root / side / f'{name}-client.log') for name in SCENARIOS}
    for name, expected in EXPECTED.items():
        reference, candidate = (normalized(logs[side][name]) for side in SIDES)
        require(reference == candidate == expected, f'{name}: unexpected normalized difference or trace')
    require(normalized(logs['kamailio']['cancel']) == [('CANCEL', 200), ('INVITE', 487)],
            'reference CANCEL trace is not the known difference')
    require(normalized(logs['ksip']['cancel']) == [('CANCEL', 200), ('INVITE', 180), ('INVITE', 487)],
            'KSIP CANCEL trace is not the known difference')
    delay = None
    for side in SIDES:
        observed = validate_side(side, logs[side]['cancel'], capture(root / side / 'client.pcap'),
                                 capture(root / side / 'upstream.pcap'))
        if side == 'ksip':
            delay = observed
    return delay


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        require(len(argv) == 1, 'usage: early_cancel_difference.py /artifacts')
        delay = diagnose(Path(argv[0]))
    except (ValueError, OSError, UnicodeError, OverflowError, struct.error) as exc:
        print(f'FAIL early-CANCEL difference diagnosis: {exc}', file=sys.stderr)
        return 1
    print('DIAGNOSED: only the known early-CANCEL 180 difference; unaffected traces 3/3 match; '
          'both CANCEL transactions and KSIP provisional gate passed; '
          f'KSIP 180 delay={delay * 1000:.3f} ms. '
          'Strict comparison remains FAILED; this diagnostic does not approve or waive it.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
