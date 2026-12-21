"""Drive deterministic synthetic UAC traffic and assert SIPp-side packet traces."""
import json
import re
import socket
import struct
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = ('172.29.84.10', 5060)
SOURCE = ('172.29.84.20', 5061)
UAS = ('172.29.84.11', 9000)
results = []


def control(action, name=None):
    with socket.create_connection(UAS, timeout=3) as conn:
        conn.sendall((json.dumps({'action': action, 'name': name}) + '\n').encode())
        reply = json.loads(conn.makefile('rb').readline(4096))
    assert reply['ok'], reply
    return reply


def field(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    assert match, f'missing {name}: {packet[:1000]}'
    return match.group(1).strip()


def request(method, callid, branch, to='<sip:100@sip.lab.invalid>', uri='sip:100@sip.lab.invalid', routes='', cseq=1):
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=fault-caller\r\n'
            f'To: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()


def receive(sock, trace, predicate, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sock.settimeout(max(.01, end - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        assert peer == KSIP, f'unexpected source {peer}'
        packet = data.decode('ascii')
        trace.append(packet)
        if predicate(packet):
            return packet
    raise AssertionError(f'timed out; received {[p.splitlines()[0] for p in trace]}')


def status(packet, code, method):
    return packet.startswith(f'SIP/2.0 {code} ') and field(packet, 'CSeq').endswith(f' {method}')


def packets():
    data = (OUT / 'upstream.pcap').read_bytes()
    assert len(data) >= 24, 'capture not ready'
    magic = data[:4]
    order = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    assert magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    link = struct.unpack_from(order + 'I', data, 20)[0]
    offset = 24
    while offset + 16 <= len(data):
        sec, subsec, captured, _ = struct.unpack_from(order + 'IIII', data, offset)
        start = offset + 16
        if start + captured > len(data):
            break
        frame = data[start:start + captured]
        offset = start + captured
        ipstart = {1: 14, 113: 16, 276: 20}.get(link)
        assert ipstart is not None, f'unsupported capture link {link}'
        if len(frame) < ipstart + 28 or frame[ipstart] >> 4 != 4:
            continue
        ihl = (frame[ipstart] & 15) * 4
        if frame[ipstart + 9] != 17 or len(frame) < ipstart + ihl + 8:
            continue
        src = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        dst = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        yield sec + subsec / 1_000_000, src, dst, frame[ipstart + ihl + 8:].decode('ascii', errors='replace')


def captured(callid, name):
    # Kernel capture buffers can flush after the SIP exchange has completed.
    end = time.monotonic() + 4
    traffic = []
    while time.monotonic() < end:
        traffic = [(t, s, d, p) for t, s, d, p in packets() if f'Call-ID: {callid}\r\n' in p]
        upstream_invites = [p for _, s, _, p in traffic if s == KSIP[0] and p.startswith('INVITE ')]
        if name == 'retransmit':
            ready = len(upstream_invites) >= 2
        elif name == 'cancel':
            ready = any(s == KSIP[0] and p.startswith('CANCEL ') for _, s, _, p in traffic)
        elif name == 'race':
            ready = any(s == KSIP[0] and p.startswith('ACK ') for _, s, _, p in traffic) and any(
                s == KSIP[0] and p.startswith('BYE ') for _, s, _, p in traffic)
        else:
            ready = bool(upstream_invites)
        if ready:
            return traffic
        time.sleep(.1)
    return traffic


def assert_one_branch(trace):
    invites = [p for _, s, d, p in trace if s == KSIP[0] and d == '172.29.84.11' and p.startswith('INVITE ')]
    assert invites, 'no INVITE reached SIPp'
    branches = {re.search(r'(?i)\bbranch=([^;\s,]+)', field(p, 'Via')).group(1) for p in invites}
    assert len(branches) == 1, f'multiple logical branches: {branches}'
    return next(iter(branches)), len(invites)


def scenario(name):
    callid = f'fault-{name}-{uuid.uuid4().hex}@lab.invalid'
    branch = f'z9hG4bK-fault-{uuid.uuid4().hex}'
    trace = []
    cancel_sent_at = None
    control('start', name)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(SOURCE)
            invite = request('INVITE', callid, branch)
            sock.sendto(invite, KSIP)
            if name == 'retransmit':
                time.sleep(.2)
                sock.sendto(invite, KSIP)
                final = receive(sock, trace, lambda p: status(p, 486, 'INVITE'), 8)
                sock.sendto(request('ACK', callid, branch, to=field(final, 'To')), KSIP)
            elif name == 'cancel':
                time.sleep(.2)
                sock.sendto(request('CANCEL', callid, branch), KSIP)
                cancel_sent_at = time.time()
                receive(sock, trace, lambda p: status(p, 200, 'CANCEL'), 5)
                final = receive(sock, trace, lambda p: status(p, 487, 'INVITE'), 8)
                sock.sendto(request('ACK', callid, branch, to=field(final, 'To')), KSIP)
            elif name == 'race':
                time.sleep(.2)
                sock.sendto(request('CANCEL', callid, branch), KSIP)
                receive(sock, trace, lambda p: status(p, 200, 'CANCEL'), 5)
                final = receive(sock, trace, lambda p: status(p, 200, 'INVITE'), 8)
                contact = re.search(r'<(sip:[^>]+)>', field(final, 'Contact')).group(1)
                routes = ''.join(f'Route: {v.strip()}\r\n' for v in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)))
                sock.sendto(request('ACK', callid, branch + '-ack', to=field(final, 'To'), uri=contact, routes=routes), KSIP)
                time.sleep(.2)
                sock.sendto(request('BYE', callid, branch + '-bye', to=field(final, 'To'), uri=contact, routes=routes, cseq=2), KSIP)
                receive(sock, trace, lambda p: status(p, 200, 'BYE'), 8)
            else:
                final = receive(sock, trace, lambda p: status(p, 408, 'INVITE'), 38)
                sock.sendto(request('ACK', callid, branch, to=field(final, 'To')), KSIP)
        traffic = captured(callid, name)
        outbound_branch, invite_count = assert_one_branch(traffic)
        if name == 'retransmit':
            assert invite_count >= 2, f'expected downstream retransmission, saw {invite_count} INVITE'
        if name == 'cancel':
            rings = [t for t, s, _, p in traffic if s == '172.29.84.11' and p.startswith('SIP/2.0 180 ')]
            cancels = [(t, p) for t, s, _, p in traffic if s == KSIP[0] and p.startswith('CANCEL ')]
            assert rings and min(rings) > cancel_sent_at, 'upstream provisional preceded ingress CANCEL'
            assert cancels and min(t for t, _ in cancels) >= min(rings), 'CANCEL forwarded before downstream provisional'
            assert all(outbound_branch in field(p, 'Via') for _, p in cancels), 'CANCEL changed transaction branch'
        elif name == 'race':
            ack = [t for t, s, _, p in traffic if s == KSIP[0] and p.startswith('ACK ')]
            bye = [t for t, s, _, p in traffic if s == KSIP[0] and p.startswith('BYE ')]
            final = [t for t, s, _, p in traffic if s == '172.29.84.11' and status(p, 200, 'INVITE')]
            assert final and ack and bye and min(final) <= min(ack) < min(bye), 'expected final 200, then ACK, then BYE at upstream'
        assert not (OUT / 'alternate.log').read_text(), 'unexpected traffic to alternate target'
        if name != 'timeout':
            deadline = time.monotonic() + 3
            exit_code = None
            while time.monotonic() < deadline:
                exit_code = control('status')['exit']
                if exit_code is not None:
                    break
                time.sleep(.1)
            assert exit_code == 0, f'SIPp UAS did not complete successfully: exit={exit_code}'
        print(f'{name}: upstream INVITEs={invite_count}, branches=1', flush=True)
    finally:
        (OUT / f'{name}-client.log').write_text('\n---\n'.join(trace), encoding='utf-8')
        control('stop')


def ready():
    end = time.monotonic() + 30
    while time.monotonic() < end:
        try:
            control('status')
            if not (OUT / 'alternate.log').exists() or not (OUT / 'upstream.pcap').exists():
                time.sleep(.2)
                continue
            callid = f'health-{uuid.uuid4().hex}@lab.invalid'
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(SOURCE)
                sock.settimeout(.5)
                sock.sendto(request('OPTIONS', callid, 'z9hG4bK-health', uri='sip:health@localhost'), KSIP)
                if sock.recvfrom(65535)[0].startswith(b'SIP/2.0 200 '):
                    return
        except (OSError, AssertionError):
            pass
        time.sleep(.2)
    raise AssertionError('lab did not become ready in 30 seconds')


def check(name, fn):
    started = time.monotonic()
    try:
        fn()
        error = None
        print(f'PASS {name}', flush=True)
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    results.append({'name': name, 'seconds': round(time.monotonic() - started, 3), 'error': error})
    return error is None


if check('ready', ready):
    for name in ('retransmit', 'cancel', 'race', 'timeout'):
        check(name, lambda name=name: scenario(name))
(OUT / 'results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
suite = ET.Element('testsuite', name='ksip-faults', tests=str(len(results)), failures=str(sum(bool(r['error']) for r in results)))
for result in results:
    case = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
    if result['error']:
        ET.SubElement(case, 'failure', message='scenario failed').text = result['error']
ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
raise SystemExit(1 if any(r['error'] for r in results) else 0)
