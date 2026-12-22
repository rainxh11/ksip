"""Exercise a real fixed upstream and expiry without changing the dialog pin."""
import json
import re
import socket
import struct
import sys
import time
import uuid
from pathlib import Path

KSIP = ('172.29.93.10', 5060)
SOURCE = ('172.29.93.20', 5061)
OUT = Path('/artifacts')


def field(message, name):
    result = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', message)
    assert result, f'missing {name}'
    return result.group(1).strip()


def request(method, callid, branch, to='<sip:100@sip.lab.invalid>', uri='sip:100@sip.lab.invalid', routes='', cseq=1):
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=dns-caller\r\n'
            f'To: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()


def receive(sock, callid, status, method, seconds=10):
    deadline = time.monotonic() + seconds
    seen = []
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        assert peer == KSIP
        message = data.decode('ascii')
        seen.append(message.splitlines()[0])
        if (message.startswith(f'SIP/2.0 {status} ') and field(message, 'Call-ID') == callid
                and field(message, 'CSeq').endswith(' ' + method)):
            return message
    raise AssertionError(f'missing {status} {method}; received {seen}')


def run():
    token = uuid.uuid4().hex
    callid = f'dns-{token}@lab.invalid'
    branch = f'z9hG4bK-dns-{token}'
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        deadline = time.monotonic() + 10
        while True:
            sock.sendto(request('OPTIONS', callid, branch, uri='sip:health@localhost'), KSIP)
            try:
                receive(sock, callid, 200, 'OPTIONS', .4)
                break
            except AssertionError:
                if time.monotonic() >= deadline:
                    raise
        sock.sendto(request('INVITE', callid, branch), KSIP)
        response = receive(sock, callid, 200, 'INVITE')
        to = field(response, 'To')
        contact = re.search(r'<(sip:[^>]+)>', field(response, 'Contact')).group(1)
        routes = ''.join(f'Route: {v.strip()}\r\n' for v in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', response)))
        assert routes
        sock.sendto(request('ACK', callid, branch + '-ack', to=to, uri=contact, routes=routes), KSIP)
        # The DNS TTL began no later than startup, so this is strictly after expiry.
        time.sleep(16)
        denied = f'dns-expired-{uuid.uuid4().hex}@lab.invalid'
        denied_branch = 'z9hG4bK-expired-' + uuid.uuid4().hex
        sock.sendto(request('INVITE', denied, denied_branch), KSIP)
        failure = receive(sock, denied, 503, 'INVITE')
        sock.sendto(request('ACK', denied, denied_branch, to=field(failure, 'To')), KSIP)
        sock.sendto(request('BYE', callid, branch + '-bye', to=to, uri=contact, routes=routes, cseq=2), KSIP)
        receive(sock, callid, 200, 'BYE')
    (OUT / 'calls.json').write_text(json.dumps({'accepted': callid, 'expired': denied}) + '\n', encoding='utf-8')
    print('PASS answered call, ACK, expired new INVITE 503, established BYE 200', flush=True)


def capture():
    time.sleep(.5)
    data = (OUT / 'upstream.pcap').read_bytes()
    assert len(data) >= 24
    order = '<' if data[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    link = struct.unpack_from(order + 'I', data, 20)[0]
    ipstart = {1: 14, 113: 16, 276: 20}[link]
    expected = json.loads((OUT / 'calls.json').read_text(encoding='utf-8'))
    seen = []
    offset = 24
    while offset + 16 <= len(data):
        length = struct.unpack_from(order + 'I', data, offset + 8)[0]
        frame = data[offset + 16:offset + 16 + length]
        offset += 16 + length
        if len(frame) < ipstart + 28 or frame[ipstart] >> 4 != 4 or frame[ipstart + 9] != 17:
            continue
        ihl = (frame[ipstart] & 15) * 4
        src = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        dst = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        payload = frame[ipstart + ihl + 8:].decode('ascii', errors='replace')
        if src == KSIP[0] and dst == '172.29.93.11' and payload.startswith('INVITE '):
            seen.append(payload)
    assert seen and {field(p, 'Call-ID') for p in seen} == {expected['accepted']}
    branches = {re.search(r'(?i)\bbranch=([^;\s,]+)', field(p, 'Via')).group(1) for p in seen}
    assert len(branches) == 1
    print(f'PASS upstream capture: {len(seen)} INVITE packets, one logical branch; expired call absent')


if len(sys.argv) > 1 and sys.argv[1] == 'capture':
    capture()
else:
    run()
