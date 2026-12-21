"""A phase-at-a-time UDP UAC; the host orchestrator supplies SIGHUP."""
import json
import os
import re
import socket
import struct
import sys
import time
import uuid
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = ('172.29.88.10', 5060)
SOURCE = (os.environ.get('LAB_SOURCE', '172.29.88.20'), 5061)


def field(packet, name):
    found = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    assert found, f'missing {name}'
    return found.group(1).strip()


def request(method, callid, branch, to='<sip:100@sip.lab.invalid>', uri='sip:100@sip.lab.invalid', routes='', cseq=1):
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=recovery-caller\r\n'
            f'To: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()


def receive(sock, callid, code, method, timeout=10):
    deadline = time.monotonic() + timeout
    seen = []
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        assert peer == KSIP, f'unexpected source {peer}'
        packet = data.decode('ascii')
        seen.append(packet)
        if (packet.startswith(f'SIP/2.0 {code} ') and field(packet, 'Call-ID') == callid
                and field(packet, 'CSeq').endswith(' ' + method)):
            return packet
    raise AssertionError(f'missing {code} {method}; saw {[p.splitlines()[0] for p in seen]}')


def sock_open():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(SOURCE)
    return sock


def new_call(prefix):
    token = uuid.uuid4().hex
    callid = f'recovery-{prefix}-{token}@lab.invalid'
    branch = f'z9hG4bK-recovery-{token}'
    return callid, branch


def save(name, value):
    (OUT / f'{name}.json').write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def load(name):
    return json.loads((OUT / f'{name}.json').read_text(encoding='utf-8'))


def initial():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with sock_open() as sock:
            callid, branch = new_call('health')
            wire = request('OPTIONS', callid, branch, uri='sip:health@localhost')
            sock.sendto(wire, KSIP)
            try:
                receive(sock, callid, 200, 'OPTIONS', .5)
                print('PASS readiness', flush=True)
                return
            except (TimeoutError, AssertionError):
                time.sleep(.2)
    raise AssertionError('KSIP did not become ready')


def stateless_silent():
    callid, branch = new_call('stateless')
    with sock_open() as sock:
        sock.sendto(request('OPTIONS', callid, branch, uri='sip:route@sip.lab.invalid'), KSIP)
        sock.settimeout(.75)
        try:
            data, _ = sock.recvfrom(65535)
        except TimeoutError:
            print('PASS generic stateless application routing disabled', flush=True)
            return
        raise AssertionError(f'generic stateless request received a response: {data[:100]!r}')


def begin(name):
    callid, branch = new_call(name)
    invite = request('INVITE', callid, branch)
    with sock_open() as sock:
        sock.sendto(invite, KSIP)
        response = receive(sock, callid, 200, 'INVITE')
    contact = re.search(r'<(sip:[^>]+)>', field(response, 'Contact'))
    assert contact, 'missing upstream Contact'
    routes = ''.join(f'Route: {v.strip()}\r\n' for v in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', response)))
    assert routes, 'missing proxy Record-Route'
    save(name, {'callid': callid, 'branch': branch, 'invite': invite.decode(), 'to': field(response, 'To'),
                'contact': contact.group(1), 'routes': routes, 'response': response})
    print(f'PASS {name} initial 200', flush=True)


def pinned():
    dialog = load('active')
    with sock_open() as sock:
        sock.sendto(dialog['invite'].encode(), KSIP)
        response = receive(sock, dialog['callid'], 200, 'INVITE')
        assert field(response, 'To') == dialog['to'], 'pinned INVITE changed dialog'
    print('PASS original transaction retained after swap', flush=True)


def finish(name):
    dialog = load(name)
    with sock_open() as sock:
        sock.sendto(request('ACK', dialog['callid'], dialog['branch'] + '-ack', to=dialog['to'],
                            uri=dialog['contact'], routes=dialog['routes']), KSIP)
        sock.sendto(request('BYE', dialog['callid'], dialog['branch'] + '-bye', to=dialog['to'],
                            uri=dialog['contact'], routes=dialog['routes'], cseq=2), KSIP)
        receive(sock, dialog['callid'], 200, 'BYE')
    print(f'PASS {name} ACK/BYE teardown', flush=True)


def denied(name, status=403):
    callid, branch = new_call(name)
    with sock_open() as sock:
        sock.sendto(request('INVITE', callid, branch), KSIP)
        response = receive(sock, callid, status, 'INVITE')
        sock.sendto(request('ACK', callid, branch, to=field(response, 'To')), KSIP)
    save(name, {'callid': callid, 'branch': branch, 'response': response})
    print(f'PASS {name} denial {status}', flush=True)


def unauthorized():
    callid, branch = new_call('unauthorized')
    with sock_open() as sock:
        sock.sendto(request('INVITE', callid, branch), KSIP)
        sock.settimeout(1)
        try:
            packet, _ = sock.recvfrom(65535)
            assert packet.startswith(b'SIP/2.0 403 '), 'untrusted source received unexpected response'
        except TimeoutError:
            pass
    save('unauthorized', {'callid': callid, 'branch': branch})
    print('PASS untrusted source denied', flush=True)


def packets(path):
    data = path.read_bytes()
    assert len(data) >= 24, 'capture missing'
    magic = data[:4]
    order = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    assert magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    link = struct.unpack_from(order + 'I', data, 20)[0]
    ipstart = {1: 14, 113: 16, 276: 20}.get(link)
    assert ipstart is not None, f'unsupported capture link {link}'
    offset = 24
    while offset + 16 <= len(data):
        captured = struct.unpack_from(order + 'I', data, offset + 8)[0]
        start = offset + 16
        if start + captured > len(data):
            break
        frame = data[start:start + captured]
        offset = start + captured
        if len(frame) < ipstart + 28 or frame[ipstart] >> 4 != 4:
            continue
        ihl = (frame[ipstart] & 15) * 4
        if frame[ipstart + 9] != 17 or len(frame) < ipstart + ihl + 8:
            continue
        src = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        dst = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        yield src, dst, frame[ipstart + ihl + 8:].decode('ascii', errors='replace')


def capture_assertions():
    time.sleep(.3)
    messages = [p for s, d, p in packets(OUT / 'upstream.pcap')
                if s == KSIP[0] and d == '172.29.88.11']
    outbound = [p for p in messages if p.startswith('INVITE ')]
    expected = {load('active')['callid']}
    actual = {field(p, 'Call-ID') for p in outbound}
    assert actual == expected, f'unexpected upstream INVITE Call-IDs: {actual ^ expected}'
    details = {}
    for callid in expected:
        invites = [p for p in outbound if field(p, 'Call-ID') == callid]
        branches = {re.search(r'(?i)\bbranch=([^;\s,]+)', field(p, 'Via')).group(1) for p in invites}
        assert len(branches) == 1, f'duplicate logical INVITE branches: {branches}'
        relevant = [p for p in messages if re.search(r'(?im)^Call-ID:\s*' + re.escape(callid) + r'\s*\r?$', p)]
        assert any(p.startswith('ACK ') for p in relevant), 'fallback ACK not sent upstream'
        assert any(p.startswith('BYE ') for p in relevant), 'fallback BYE not sent upstream'
        details[callid] = {'invite_packets': len(invites), 'branches': sorted(branches)}
    for name in ('no-fallback', 'deliberate-deny', 'unauthorized'):
        assert load(name)['callid'] not in actual, f'{name} reached upstream'
    save('capture-summary', details)
    print('PASS capture: exactly one call ID and branch; denied calls never relayed', flush=True)


action = sys.argv[1]
if action == 'health':
    initial()
elif action == 'stateless-silent':
    stateless_silent()
elif action == 'begin':
    begin(sys.argv[2])
elif action == 'pinned':
    pinned()
elif action == 'finish':
    finish(sys.argv[2])
elif action == 'deny':
    denied(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 403)
elif action == 'unauthorized':
    unauthorized()
elif action == 'capture':
    capture_assertions()
else:
    raise SystemExit('unknown probe action')


