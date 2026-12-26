"""Bounded real Asterisk 100rel call through the stock KSIP UDP proxy."""
import json
import re
import select
import socket
import struct
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path


OUT = Path('/artifacts')
KSIP = ('172.29.107.10', 5060)
PBX = ('172.29.107.11', 5060)
SOURCE = ('172.29.107.20', 5061)
URI = 'sip:100@sip.lab.invalid'
FROM = '<sip:caller@sip.lab.invalid>;tag=prack-caller'
TRACE = []
RESULTS = []
DETAILS = {}


def fields(text, name):
    return [line.split(':', 1)[1].strip() for line in text.split('\r\n')[1:]
            if line.lower().startswith(name.lower() + ':')]


def field(text, name):
    found = fields(text, name)
    assert len(found) == 1, (name, found)
    return found[0]


def record(direction, text):
    assert len(TRACE) < 256, 'SIP trace packet bound exceeded'
    TRACE.append({'direction': direction, 'seconds': time.monotonic(), 'sip': text})
    (OUT / 'sip-trace.json').write_text(json.dumps(TRACE, indent=2) + '\n', encoding='utf-8')


def send(sock, packet):
    record('caller-to-ksip', packet.decode('ascii'))
    sock.sendto(packet, KSIP)


def receive(sock, deadline):
    remaining = deadline - time.monotonic()
    assert remaining > 0, 'SIP response deadline expired'
    if not select.select([sock], [], [], remaining)[0]:
        return None
    packet, peer = sock.recvfrom(16385)
    assert peer == KSIP and len(packet) <= 16384, (peer, len(packet))
    head, body = packet.split(b'\r\n\r\n', 1)
    text = head.decode('ascii')
    assert len(text.split('\r\n')) <= 128, 'header count exceeded'
    assert int(field(text, 'Content-Length')) == len(body), 'invalid response framing'
    record('ksip-to-caller', packet.decode('ascii'))
    return text


def request(method, call, branch, cseq, to='<sip:100@sip.lab.invalid>', uri=URI,
            routes=(), extra='', body=''):
    route_headers = ''.join(f'Route: {route}\r\n' for route in routes)
    content_type = 'Content-Type: application/sdp\r\n' if body else ''
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: {FROM}\r\nTo: {to}\r\nCall-ID: {call}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{route_headers}Max-Forwards: 70\r\n{extra}{content_type}'
            f'Content-Length: {len(body.encode())}\r\n\r\n{body}').encode('ascii')


def correlated(text, call, method, cseq, branch, to=None):
    assert text.startswith('SIP/2.0 '), text
    assert field(text, 'Call-ID') == call, text
    assert field(text, 'CSeq') == f'{cseq} {method}', text
    assert field(text, 'From') == FROM, text
    via = field(text, 'Via')
    assert via.startswith(f'SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};'), via
    assert re.search(r'(?:^|;)branch=' + re.escape(branch) + r'(?:;|$)', via), via
    if to is not None:
        assert field(text, 'To') == to, text
    assert not fields(text, 'Route'), text
    return int(text.split(' ', 2)[1])


def dialog(text):
    to = field(text, 'To')
    assert to.startswith('<sip:100@sip.lab.invalid>;tag='), to
    contact = re.fullmatch(r'<(sip:[^>]+)>(?:;[^\r\n]*)?', field(text, 'Contact'))
    assert contact and re.fullmatch(r'sip:(?:[^@;:]+@)?' + re.escape(PBX[0]) +
                                    r':5060(?:;[^\s<>]*)?', contact.group(1)), fields(text, 'Contact')
    routes = [value.strip() for line in fields(text, 'Record-Route') for value in line.split(',')]
    assert len(routes) == 1, ('expected one learned UDP Record-Route', routes)
    assert re.fullmatch(r'<sip:' + re.escape(KSIP[0]) + r':5060;(?:transport=udp;)?lr>', routes[0]), routes
    return to, contact.group(1), list(reversed(routes))


def ready(sock):
    capture_deadline = time.monotonic() + 15
    while not (OUT / 'peer.pcap').exists() or (OUT / 'peer.pcap').stat().st_size < 24:
        assert time.monotonic() < capture_deadline, 'Asterisk capture did not become ready'
        time.sleep(.1)
    deadline = time.monotonic() + 30
    call = 'prack-health-' + uuid.uuid4().hex
    packet = request('OPTIONS', call, 'z9hG4bK-' + call, 1, uri='sip:health@localhost')
    for _ in range(120):
        assert time.monotonic() < deadline, 'KSIP health deadline expired'
        send(sock, packet)
        response = receive(sock, min(deadline, time.monotonic() + .25))
        if response is not None:
            assert field(response, 'Call-ID') == call, response
            assert response.startswith('SIP/2.0 200 '), response
            return
    raise AssertionError('KSIP did not become ready within 30 seconds')


def reliable_call(sock):
    call = 'ksip-real-prack-' + uuid.uuid4().hex
    branch = 'z9hG4bK-' + call
    offer = (f'v=0\r\no=prack 1 1 IN IP4 {SOURCE[0]}\r\ns=KSIP 100rel signaling\r\n'
             f'c=IN IP4 {SOURCE[0]}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\n'
             'a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
    invite = request('INVITE', call, branch, 1,
                     extra='Supported: 100rel\r\nRequire: 100rel\r\n', body=offer)
    deadline = time.monotonic() + 20
    pending, next_send, interval = invite, time.monotonic(), .5
    provisional = prack = early = final = None
    prack_ok = False
    order = []
    for _ in range(128):
        now = time.monotonic()
        assert now < deadline, 'INVITE/PRACK call deadline expired'
        if pending is not None and now >= next_send:
            send(sock, pending)
            next_send = now + interval
            interval = min(interval * 2, 4)
        response = receive(sock, min(deadline, next_send) if pending is not None else deadline)
        if response is None:
            continue
        if field(response, 'Call-ID') != call:
            assert field(response, 'Call-ID').startswith('prack-health-'), response
            continue
        cseq = field(response, 'CSeq')
        if cseq == '2 PRACK':
            assert prack is not None, 'unsolicited PRACK response'
            status = correlated(response, call, 'PRACK', 2, branch + '-prack', early[0])
            assert status in (100, 200), response
            if status == 200:
                if not prack_ok:
                    order.append('200 PRACK')
                prack_ok, pending = True, None
            continue
        status = correlated(response, call, 'INVITE', 1, branch)
        if status == 100:
            if pending == invite:
                pending = None
            continue
        if status == 183:
            assert '100rel' in [token.strip().lower() for value in fields(response, 'Require')
                                for token in value.split(',')], response
            rseq = field(response, 'RSeq')
            assert rseq.isdigit() and 0 < int(rseq) < 2 ** 31, rseq
            learned = dialog(response)
            if provisional is None:
                provisional, early = rseq, learned
                order.append('183 reliable INVITE')
                prack = request('PRACK', call, branch + '-prack', 2, *early,
                                extra=f'RAck: {rseq} 1 INVITE\r\n')
                pending, next_send, interval = prack, time.monotonic(), .5
            else:
                assert rseq == provisional and learned == early, 'reliable provisional identity changed'
                send(sock, prack)
            continue
        assert status == 200, ('unexpected INVITE status', status, response)
        assert prack_ok, 'INVITE 200 preceded successful PRACK 200'
        final = dialog(response)
        assert final == early, ('final dialog identity/route changed', final, early)
        assert 'asterisk' in field(response, 'Server').lower(), 'final response is not from real Asterisk'
        order.append('200 INVITE')
        break
    assert final is not None and prack_ok, 'missing reliable provisional/PRACK/final success'
    ack = request('ACK', call, branch + '-ack', 1, *final)
    send(sock, ack)
    order.append('ACK')
    bye = request('BYE', call, branch + '-bye', 3, *final)
    pending, next_send, interval = bye, time.monotonic(), .5
    bye_deadline = time.monotonic() + 5
    for _ in range(64):
        now = time.monotonic()
        assert now < bye_deadline, 'BYE 200 deadline expired'
        if now >= next_send:
            send(sock, pending)
            next_send = now + interval
            interval = min(interval * 2, 2)
        response = receive(sock, min(bye_deadline, next_send))
        if response is None:
            continue
        assert field(response, 'Call-ID') == call, response
        if field(response, 'CSeq') == '1 INVITE':
            assert correlated(response, call, 'INVITE', 1, branch, final[0]) == 200, response
            send(sock, ack)
            continue
        if field(response, 'CSeq') == '2 PRACK':
            assert correlated(response, call, 'PRACK', 2, branch + '-prack', final[0]) == 200, response
            continue
        assert correlated(response, call, 'BYE', 3, branch + '-bye', final[0]) == 200, response
        order.append('200 BYE')
        DETAILS.update(call_id=call, rseq=provisional, rack=f'{provisional} 1 INVITE',
                       to=final[0], remote_target=final[1], routes=final[2], order=order,
                       media_verified=False)
        return
    raise AssertionError('BYE packet bound exceeded')


def peer_packets():
    data = (OUT / 'peer.pcap').read_bytes()
    assert len(data) >= 24 and data[:4] == b'\xd4\xc3\xb2\xa1', 'missing Ethernet capture'
    assert len(data) <= 64 * 1024 * 1024, 'capture byte bound exceeded'
    assert struct.unpack_from('<I', data, 20)[0] == 1, 'expected Ethernet capture'
    offset = 24
    while offset + 16 <= len(data):
        seconds, micros, size, _ = struct.unpack_from('<IIII', data, offset)
        offset += 16
        if offset + size > len(data):
            break
        frame = data[offset:offset + size]
        offset += size
        if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 17:
            continue
        ihl = (frame[14] & 15) * 4
        start = 14 + ihl
        if ihl < 20 or len(frame) < start + 8:
            continue
        source = (socket.inet_ntoa(frame[26:30]), struct.unpack_from('!H', frame, start)[0])
        destination = (socket.inet_ntoa(frame[30:34]), struct.unpack_from('!H', frame, start + 2)[0])
        length = struct.unpack_from('!H', frame, start + 4)[0]
        text = frame[start + 8:start + length].decode('ascii', errors='replace')
        if fields(text, 'Call-ID') == [DETAILS['call_id']]:
            yield seconds + micros / 1_000_000, source, destination, text


def wire_assertions():
    deadline = time.monotonic() + 5
    while True:
        try:
            rows = list(peer_packets())
            sent = [text for _, source, destination, text in rows if source == KSIP and destination == PBX]
            replies = [(stamp, text) for stamp, source, destination, text in rows if source == PBX and destination == KSIP]
            invites = [text for text in sent if text.startswith('INVITE ')]
            assert invites, 'Asterisk did not receive INVITE'
            branches = {re.search(r';branch=([^;\r\n ]+)', fields(text, 'Via')[0]).group(1) for text in invites}
            assert len(branches) == 1, 'multiple downstream logical INVITE branches'
            for method, cseq in (('PRACK', 2), ('ACK', 1), ('BYE', 3)):
                requests = [text for text in sent if text.startswith(method + ' ')]
                assert requests, f'Asterisk did not receive {method}'
                for text in requests:
                    assert field(text, 'CSeq') == f'{cseq} {method}', text
                    assert field(text, 'To') == DETAILS['to'] and field(text, 'From') == FROM, text
                    assert not fields(text, 'Route'), text
                    assert text.startswith(f'{method} {DETAILS["remote_target"]} SIP/2.0'), text
                    if method == 'PRACK':
                        assert field(text, 'RAck') == DETAILS['rack'], text
            reliable = [stamp for stamp, text in replies if text.startswith('SIP/2.0 183 ')
                        and field(text, 'RSeq') == DETAILS['rseq']]
            prack_ok = [stamp for stamp, text in replies if text.startswith('SIP/2.0 200 ')
                        and field(text, 'CSeq') == '2 PRACK']
            invite_ok = [stamp for stamp, text in replies if text.startswith('SIP/2.0 200 ')
                         and field(text, 'CSeq') == '1 INVITE']
            bye_ok = [stamp for stamp, text in replies if text.startswith('SIP/2.0 200 ')
                      and field(text, 'CSeq') == '3 BYE']
            assert reliable and prack_ok and invite_ok and bye_ok, 'missing real Asterisk response evidence'
            assert min(reliable) < min(prack_ok) < min(invite_ok) < min(bye_ok), 'wrong Asterisk signaling order'
            DETAILS.update(wire_verified=True, downstream_invite_branches=sorted(branches))
            return
        except (AssertionError, FileNotFoundError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)


def case(name, operation):
    started = time.monotonic()
    error = None
    try:
        operation()
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    else:
        print(f'PASS {name}', flush=True)
    RESULTS.append(dict(name=name, seconds=round(time.monotonic() - started, 6), error=error))
    return error is None


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        if case('ksip-health', lambda: ready(sock)):
            if case('real-asterisk-reliable-183-prack-ack-bye', lambda: reliable_call(sock)):
                case('real-asterisk-wire-order-and-route-consumption', wire_assertions)
    failures = sum(result['error'] is not None for result in RESULTS)
    suite = ET.Element('testsuite', name='ksip-real-asterisk-prack', tests=str(len(RESULTS)), failures=str(failures))
    for result in RESULTS:
        test = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
        if result['error']:
            ET.SubElement(test, 'failure', message='assertion failed').text = result['error']
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    (OUT / 'results.json').write_text(json.dumps(dict(results=RESULTS, details=DETAILS), indent=2) + '\n', encoding='utf-8')
    print(f'RESULT tests={len(RESULTS)} failures={failures}', json.dumps(DETAILS, sort_keys=True), flush=True)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
