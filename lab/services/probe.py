"""Synthetic SIP calls and named-service metrics for an isolated lab."""
import json
import re
import socket
import struct
import time
import traceback
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = ('172.29.89.10', 5060)
SOURCE = ('172.29.89.20', 5061)
UPSTREAM = '172.29.89.11'
SERVICES = {'rest': 'rest', 'postgres': 'postgres-adapter', 'mariadb': 'mariadb-adapter'}
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
results = []
calls = {}
baseline = {}


def metric(service):
    with HTTP.open(f'http://{SERVICES[service]}:8080/metrics', timeout=2) as response:
        assert response.status == 200
        return json.load(response)


def seen(service, user):
    return metric(service)['by_user'].get(user, 0)


def field(packet, name):
    found = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    assert found, f'missing {name}: {packet[:800]}'
    return found.group(1).strip()


def request(method, user, callid, branch, to=None, uri=None, routes='', cseq=1):
    to = to or f'<sip:{user}@sip.lab.invalid>'
    uri = uri or f'sip:{user}@sip.lab.invalid'
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=service-caller\r\n'
            f'To: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()


def new_call(name):
    unique = uuid.uuid4().hex
    return f'services-{name}-{unique}@lab.invalid', f'z9hG4bK-services-{unique}'


def receive(sock, trace, predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        assert peer == KSIP, f'unexpected SIP source {peer}'
        message = data.decode('ascii')
        trace.append(message)
        if predicate(message):
            return message
    raise AssertionError(f'timed out; responses: {[p.splitlines()[0] for p in trace]}')


def status(packet, code, method):
    return packet.startswith(f'SIP/2.0 {code} ') and field(packet, 'CSeq').endswith(' ' + method)


def socket_open():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(SOURCE)
    return sock


def health(sock, trace):
    callid, branch = new_call('health')
    sock.sendto(request('OPTIONS', 'health', callid, branch, uri='sip:health@localhost'), KSIP)
    return receive(sock, trace, lambda p: status(p, 200, 'OPTIONS') and field(p, 'Call-ID') == callid, 2)


def ready():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            for service in SERVICES:
                baseline[service] = metric(service)
            assert (OUT / 'upstream.pcap').exists(), 'upstream capture not started'
            with socket_open() as sock:
                health(sock, [])
            return
        except (OSError, AssertionError, ValueError, KeyError):
            time.sleep(.2)
    raise AssertionError('services lab not ready in 30 seconds')


def positive(user):
    callid, branch = new_call(user)
    calls[user] = callid
    trace = []
    with socket_open() as sock:
        invite = request('INVITE', user, callid, branch)
        sock.sendto(invite, KSIP)
        if user == '100':
            sock.sendto(invite, KSIP)  # Same transaction must not duplicate external work.
        final = receive(sock, trace, lambda p: status(p, 200, 'INVITE') and field(p, 'Call-ID') == callid)
        contact = re.search(r'<(sip:[^>]+)>', field(final, 'Contact'))
        assert contact
        routes = ''.join(f'Route: {v.strip()}\r\n' for v in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)))
        assert routes, 'missing proxy Record-Route'
        sock.sendto(request('ACK', user, callid, branch + '-ack', to=field(final, 'To'), uri=contact.group(1), routes=routes), KSIP)
        sock.sendto(request('BYE', user, callid, branch + '-bye', to=field(final, 'To'), uri=contact.group(1), routes=routes, cseq=2), KSIP)
        receive(sock, trace, lambda p: status(p, 200, 'BYE') and field(p, 'Call-ID') == callid)
    (OUT / f'{user}-client.log').write_text('\n---\n'.join(trace), encoding='utf-8')


def rejected(user, expected, minimum=0):
    callid, branch = new_call(user)
    calls[user] = callid
    trace = []
    with socket_open() as sock:
        started = time.monotonic()
        sock.sendto(request('INVITE', user, callid, branch), KSIP)
        final = receive(sock, trace, lambda p: status(p, expected, 'INVITE') and field(p, 'Call-ID') == callid)
        elapsed = time.monotonic() - started
        assert elapsed >= minimum, f'{user} failed prematurely ({elapsed:.3f}s)'
        sock.sendto(request('ACK', user, callid, branch, to=field(final, 'To')), KSIP)
    (OUT / f'{user}-client.log').write_text('\n---\n'.join(trace), encoding='utf-8')


def cancelled():
    user = '106'
    callid, branch = new_call(user)
    calls[user] = callid
    trace = []
    old = seen('rest', user)
    with socket_open() as sock:
        started = time.monotonic()
        invite = request('INVITE', user, callid, branch)
        sock.sendto(invite, KSIP)
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline and seen('rest', user) == old:
            time.sleep(.02)
        assert seen('rest', user) == old + 1, 'delayed service request was not observed'
        sock.sendto(invite, KSIP)
        sock.sendto(invite, KSIP)
        before_health = time.monotonic()
        health(sock, trace)
        assert time.monotonic() - before_health < 1, 'native OPTIONS stalled behind service I/O'
        assert time.monotonic() - started < 1.1, 'cancellation was not issued before the delayed completion'
        sock.sendto(request('CANCEL', user, callid, branch), KSIP)
        pending = {'cancel', 'invite'}
        order = []
        deadline = time.monotonic() + 5
        invite_final = None
        while pending and time.monotonic() < deadline:
            response = receive(sock, trace, lambda p: field(p, 'Call-ID') == callid and (
                status(p, 200, 'CANCEL') or status(p, 487, 'INVITE')), deadline - time.monotonic())
            if status(response, 200, 'CANCEL'):
                if 'cancel' in pending:
                    order.append('cancel')
                pending.discard('cancel')
            else:
                if 'invite' in pending:
                    order.append('invite')
                pending.discard('invite')
                invite_final = response
        assert not pending, f'missing cancellation results: {pending}'
        assert order == ['cancel', 'invite'], f'unexpected cancellation order: {order}'
        sock.sendto(request('ACK', user, callid, branch, to=field(invite_final, 'To')), KSIP)
        time.sleep(max(0, 1.6 - (time.monotonic() - started)))
    (OUT / f'{user}-client.log').write_text('\n---\n'.join(trace), encoding='utf-8')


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


def assertions():
    assert set(calls) == set(str(i) for i in range(100, 110)), f'incomplete cases: {sorted(calls)}'
    deadline = time.monotonic() + 4
    outgoing = []
    while time.monotonic() < deadline:
        outgoing = [p for s, d, p in packets(OUT / 'upstream.pcap') if s == KSIP[0] and d == UPSTREAM and p.startswith('INVITE ')]
        if {field(p, 'Call-ID') for p in outgoing} >= {calls[u] for u in ('100', '101', '102')}:
            break
        time.sleep(.1)
    actual = {field(p, 'Call-ID') for p in outgoing}
    expected = {calls[u] for u in ('100', '101', '102')}
    assert actual == expected, f'unexpected/missing upstream INVITEs: {actual ^ expected}'
    branches = {}
    for user in ('100', '101', '102'):
        invites = [p for p in outgoing if field(p, 'Call-ID') == calls[user]]
        assert all(p.startswith(f'INVITE sip:{user}@asterisk-a.invalid SIP/2.0\r\n') for p in invites), f'{user} changed relay identity'
        ids = {re.search(r'(?i)\bbranch=([^;\s,]+)', field(p, 'Via')).group(1) for p in invites}
        assert len(ids) == 1, f'{user} caused multiple logical branches: {ids}'
        branches[user] = {'packets': len(invites), 'branches': sorted(ids)}
    expected_by_service = {'rest': ('100', '103', '106', '107', '108'), 'postgres': ('101', '104'), 'mariadb': ('102', '105')}
    metrics = {name: metric(name) for name in SERVICES}
    for service, users in expected_by_service.items():
        assert metrics[service]['total'] - baseline[service]['total'] == len(users), f'{service} unexpected operation total'
        all_users = set(baseline[service]['by_user']) | set(metrics[service]['by_user'])
        for user in all_users:
            delta = metrics[service]['by_user'].get(user, 0) - baseline[service]['by_user'].get(user, 0)
            assert delta == (1 if user in users else 0), f'{service} unexpected operations for {user}: {delta}'
        for user in users:
            before = baseline[service]['by_user'].get(user, 0)
            after = metrics[service]['by_user'].get(user, 0)
            assert after - before == 1, f'{service} user {user} calls: {after - before}'
        assert metrics[service]['by_user'].get('109', 0) == baseline[service]['by_user'].get('109', 0), 'malformed capability reached adapter'
        if service != 'rest':
            assert metrics[service]['db_completed'] - baseline[service]['db_completed'] == len(users), f'{service} unexpected database read total'
            for user in users:
                before = baseline[service]['db_by_user'].get(user, 0)
                after = metrics[service]['db_by_user'].get(user, 0)
                assert after - before == 1, f'{service} user {user} database reads: {after - before}'
    (OUT / 'evidence.json').write_text(json.dumps({'branches': branches, 'baseline': baseline, 'metrics': metrics}, indent=2) + '\n', encoding='utf-8')


def check(name, fn):
    start = time.monotonic()
    try:
        fn()
        error = None
        print(f'PASS {name}', flush=True)
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    results.append({'name': name, 'seconds': round(time.monotonic() - start, 3), 'error': error})
    return error is None


if check('ready', ready):
    for user in ('100', '101', '102'):
        check(f'allow-{user}', lambda user=user: positive(user))
    for user in ('103', '104', '105'):
        check(f'deny-{user}', lambda user=user: rejected(user, 403))
    check('pending-cancel-106-and-options', cancelled)
    check('timeout-107', lambda: rejected('107', 504, minimum=1.4))
    check('service-error-108', lambda: rejected('108', 503))
    check('malformed-proposal-109', lambda: rejected('109', 500))
    check('service-and-signaling-evidence', assertions)
(OUT / 'results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
suite = ET.Element('testsuite', name='ksip-services', tests=str(len(results)), failures=str(sum(bool(r['error']) for r in results)))
for result in results:
    case = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
    if result['error']:
        ET.SubElement(case, 'failure', message='scenario failed').text = result['error']
ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
raise SystemExit(1 if any(r['error'] for r in results) else 0)
