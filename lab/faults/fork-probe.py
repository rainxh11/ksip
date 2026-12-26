"""Exercise serial/parallel proxy behavior against two controlled UDP peers."""
import json
import re
import socket
import subprocess
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = ('172.29.84.10', 5060)
SOURCE = ('172.29.84.20', 5061)
PEERS = {'a': '172.29.84.11', 'b': '172.29.84.12'}
results = []


def control(peer, action, **args):
    with socket.create_connection((PEERS[peer], 9000), timeout=3) as conn:
        conn.sendall((json.dumps({'action': action, **args}) + '\n').encode())
        response = json.loads(conn.makefile('rb').readline(4_000_000))
    assert response['ok'], response
    return response


def field(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    assert match, f'missing {name}: {packet[:1000]}'
    return match.group(1).strip()


def request(method, callid, branch, user='111', to=None, uri=None, routes='', cseq=1):
    to = to or f'<sip:{user}@sip.lab.invalid>'
    uri = uri or f'sip:{user}@sip.lab.invalid'
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=fork-caller\r\n'
            f'To: {to}\r\nCall-ID: {callid}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{routes}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()


def receive(sock, trace, predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            break
        assert peer == KSIP, f'unexpected source: {peer}'
        packet = data.decode('ascii')
        trace.append(packet)
        if predicate(packet):
            return packet
    raise AssertionError(f'timed out; received {[p.splitlines()[0] for p in trace]}')


def status(packet, code, method='INVITE'):
    return packet.startswith(f'SIP/2.0 {code} ') and field(packet, 'CSeq').endswith(' ' + method)


def events(peer, callid, method=None):
    items = control(peer, 'events', callid=callid)['events']
    return [e for e in items if e['direction'] == 'in' and (method is None or e['packet'].startswith(method + ' '))]


def wait_event(peer, callid, method, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = events(peer, callid, method)
        if found:
            return found
        time.sleep(.05)
    raise AssertionError(f'{peer} did not receive {method} for {callid}')


def reply(peer, callid, code):
    control(peer, 'respond', callid=callid, code=code)


def branch(packet):
    match = re.search(r'(?i)\bbranch=([^;\s,]+)', field(packet, 'Via'))
    assert match
    return match.group(1)


def two_branches(callid):
    a = wait_event('a', callid, 'INVITE')[0]['packet']
    b = wait_event('b', callid, 'INVITE')[0]['packet']
    assert branch(a) != branch(b), 'forks reused the same transaction branch'
    return branch(a), branch(b)


def send_dialog(sock, trace, callid, base_branch, final, index):
    contact = re.search(r'<(sip:[^>]+)>', field(final, 'Contact'))
    assert contact, 'missing response Contact'
    to = field(final, 'To')
    routes = ''.join(f'Route: {v.strip()}\r\n' for v in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)))
    sock.sendto(request('ACK', callid, base_branch + f'-ack-{index}', to=to, uri=contact.group(1), routes=routes), KSIP)
    sock.sendto(request('BYE', callid, base_branch + f'-bye-{index}', to=to, uri=contact.group(1), routes=routes, cseq=2), KSIP)
    receive(sock, trace, lambda p: status(p, 200, 'BYE'))


def no_invite(peer, callid, seconds=1.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        assert not events(peer, callid, 'INVITE'), f'unexpected INVITE at peer {peer}'
        time.sleep(.05)


def no_final(sock, trace, seconds=.5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try:
            data, peer = sock.recvfrom(65535)
        except TimeoutError:
            return
        assert peer == KSIP
        packet = data.decode('ascii')
        trace.append(packet)
        assert not re.match(r'SIP/2.0 [2-6]\d\d ', packet), f'premature final: {packet.splitlines()[0]}'


def run_case(name):
    callid = f'fork-{name}-{uuid.uuid4().hex}@lab.invalid'
    client_branch = f'z9hG4bK-fork-{uuid.uuid4().hex}'
    user = '110' if name.startswith('serial') else '111'
    trace = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(SOURCE)
            sock.sendto(request('INVITE', callid, client_branch, user=user), KSIP)
            wait_event('a', callid, 'INVITE')
            if name == 'serial-deny':
                reply('a', callid, 403)
                final = receive(sock, trace, lambda p: status(p, 403))
                no_invite('b', callid)
                sock.sendto(request('ACK', callid, client_branch, user=user, to=field(final, 'To')), KSIP)
            elif name == 'serial-retry':
                no_invite('b', callid, .3)
                reply('a', callid, 503)
                wait_event('b', callid, 'INVITE')
                reply('b', callid, 200)
                final = receive(sock, trace, lambda p: status(p, 200))
                send_dialog(sock, trace, callid, client_branch, final, 'b')
                wait_event('b', callid, 'ACK')
                wait_event('b', callid, 'BYE')
            else:
                a_branch, b_branch = two_branches(callid)
                reply('a', callid, 180)
                reply('b', callid, 180)
                receive(sock, trace, lambda p: status(p, 180))
                if name == 'sibling-cancel':
                    reply('a', callid, 200)
                    final = receive(sock, trace, lambda p: status(p, 200))
                    cancel = wait_event('b', callid, 'CANCEL')[0]['packet']
                    assert branch(cancel) == b_branch and branch(cancel) != a_branch
                    assert not events('a', callid, 'CANCEL'), 'winner received CANCEL'
                    reply('b', callid, 487)
                    wait_event('b', callid, 'ACK')
                    send_dialog(sock, trace, callid, client_branch, final, 'a')
                    wait_event('a', callid, 'ACK')
                    wait_event('a', callid, 'BYE')
                elif name == 'crossed-2xx':
                    reply('a', callid, 200)
                    reply('b', callid, 200)
                    one = receive(sock, trace, lambda p: status(p, 200))
                    two = receive(sock, trace, lambda p: status(p, 200) and field(p, 'To') != field(one, 'To'))
                    assert field(one, 'To') != field(two, 'To'), 'distinct successful dialogs collapsed'
                    for i, final in enumerate((one, two)):
                        send_dialog(sock, trace, callid, client_branch, final, i)
                    for peer in ('a', 'b'):
                        wait_event(peer, callid, 'ACK')
                        wait_event(peer, callid, 'BYE')
                elif name == 'all-negative':
                    reply('a', callid, 486)
                    no_final(sock, trace)
                    reply('b', callid, 404)
                    final = receive(sock, trace, lambda p: status(p, 404))
                    sock.sendto(request('ACK', callid, client_branch, to=field(final, 'To')), KSIP)
                    wait_event('a', callid, 'ACK')
                    wait_event('b', callid, 'ACK')
    finally:
        (OUT / f'{name}-client.log').write_text('\n---\n'.join(trace), encoding='utf-8')


def ready():
    end = time.monotonic() + 30
    while time.monotonic() < end:
        try:
            for peer in PEERS:
                control(peer, 'status')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(SOURCE)
                sock.settimeout(.5)
                sock.sendto(request('OPTIONS', f'health-{uuid.uuid4().hex}@lab.invalid', 'z9hG4bK-health', uri='sip:health@localhost'), KSIP)
                if sock.recvfrom(65535)[0].startswith(b'SIP/2.0 200 '):
                    return
        except (OSError, AssertionError):
            pass
        time.sleep(.2)
    raise AssertionError('fork lab not ready within 30 seconds')


def sipp_challenge():
    callid = f'fork-auth-{uuid.uuid4().hex}@lab.invalid'
    args = [
        'sipp', f'{KSIP[0]}:{KSIP[1]}', '-sf', '/lab/fork-challenge.xml',
        '-i', SOURCE[0], '-p', str(SOURCE[1]), '-cid_str', callid, '-m', '1',
        '-timeout', '15s', '-timeout_error', '-nostdin', '-trace_msg',
        '-message_file', str(OUT / 'challenge-messages.log'),
    ]
    with (OUT / 'challenge-sipp.log').open('wb') as log:
        process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        try:
            primary, alternate = two_branches(callid)
            # Release the 407 first. The UAC must still see a 401 with both fields.
            for peer, code, expected in (('b', 407, alternate), ('a', 401, primary)):
                reply(peer, callid, code)
                ack = wait_event(peer, callid, 'ACK')[0]['packet']
                assert branch(ack) == expected and field(ack, 'CSeq') == '1 ACK'
                assert field(ack, 'To').endswith(f';tag=fork-{peer}')
            result = process.wait(timeout=16)
            assert result == 0, f'SIPp challenge scenario failed ({result})'
            # Verify exact quoting and occurrence count independently of SIPp's
            # XML pattern syntax. Only the synthetic peer values are expected.
            lines = (OUT / 'challenge-messages.log').read_text().splitlines()
            assert lines.count('SIP/2.0 401 Unauthorized') == 1
            assert lines.count('WWW-Authenticate: Digest realm="fork-a", nonce="first"') == 1
            assert lines.count('Proxy-Authenticate: Digest realm="fork-b", nonce="second"') == 1
            assert lines.count('ACK sip:111@sip.lab.invalid SIP/2.0') == 1
            for peer in PEERS:
                assert len(events(peer, callid, 'ACK')) == 1
                assert not events(peer, callid, 'CANCEL')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=4)


def sipp_unavailable():
    callid = f'fork-unavailable-{uuid.uuid4().hex}@lab.invalid'
    args = [
        'sipp', f'{KSIP[0]}:{KSIP[1]}', '-sf', '/lab/fork-unavailable.xml',
        '-i', SOURCE[0], '-p', str(SOURCE[1]), '-cid_str', callid, '-m', '1',
        '-timeout', '15s', '-timeout_error', '-nostdin', '-trace_msg',
        '-message_file', str(OUT / 'unavailable-messages.log'),
    ]
    with (OUT / 'unavailable-sipp.log').open('wb') as log:
        process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        try:
            first = wait_event('a', callid, 'INVITE')[0]['packet']
            no_invite('b', callid, .3)
            control('a', 'respond', callid=callid, code=503, unavailable_headers=True)
            first_ack = wait_event('a', callid, 'ACK')[0]['packet']
            second = wait_event('b', callid, 'INVITE')[0]['packet']
            assert branch(first) != branch(second), 'serial attempts reused a branch'
            control('b', 'respond', callid=callid, code=503, unavailable_headers=True)
            second_ack = wait_event('b', callid, 'ACK')[0]['packet']
            for peer, invite, ack in (('a', first, first_ack), ('b', second, second_ack)):
                assert branch(ack) == branch(invite) and field(ack, 'CSeq') == '1 ACK'
                assert field(ack, 'To').endswith(f';tag=fork-{peer}')
            result = process.wait(timeout=16)
            assert result == 0, f'SIPp unavailable scenario failed ({result})'
            trace = (OUT / 'unavailable-messages.log').read_text()
            responses = re.findall(r'(?m)^SIP/2[.]0 ([2-6][0-9][0-9]) ([^\r\n]+)\r?$', trace)
            assert responses == [('500', 'Server Internal Error')], responses
            assert not re.search(r'(?im)^(Retry-After|X-Branch-Only)\s*:', trace)
            assert '503 Service Unavailable' not in trace
            assert re.search(r'(?im)^To:.*;tag=fork-a\s*$', trace)
            assert len(re.findall(r'(?m)^ACK sip:110@sip[.]lab[.]invalid SIP/2[.]0\r?$', trace)) == 1
            for peer in PEERS:
                recorded = control(peer, 'events', callid=callid)['events']
                sent = [e['packet'] for e in recorded if e['direction'] == 'out'
                        and e['packet'].startswith('SIP/2.0 503 ')]
                assert len(sent) == 1 and field(sent[0], 'Retry-After') == '60'
                assert field(sent[0], 'X-Branch-Only') == f'fork-{peer}'
                invites = events(peer, callid, 'INVITE')
                assert len({branch(e['packet']) for e in invites}) == 1, 'multiple logical attempts'
                assert len(events(peer, callid, 'ACK')) == 1
                assert not events(peer, callid, 'CANCEL')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=4)


def sipp_redirect():
    callid = f'fork-redirect-{uuid.uuid4().hex}@lab.invalid'
    args = [
        'sipp', f'{KSIP[0]}:{KSIP[1]}', '-sf', '/lab/fork-redirect.xml',
        '-i', SOURCE[0], '-p', str(SOURCE[1]), '-cid_str', callid, '-m', '1',
        '-timeout', '15s', '-timeout_error', '-nostdin', '-trace_msg',
        '-message_file', str(OUT / 'redirect-messages.log'),
    ]
    with (OUT / 'redirect-sipp.log').open('wb') as log:
        process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        try:
            first = wait_event('a', callid, 'INVITE')[0]['packet']
            no_invite('b', callid, .3)
            control('a', 'respond', callid=callid, code=302, redirect_headers=True)
            first_ack = wait_event('a', callid, 'ACK')[0]['packet']
            second = wait_event('b', callid, 'INVITE')[0]['packet']
            assert second.splitlines()[0] == 'INVITE sip:112@172.29.84.12:5060 SIP/2.0'
            assert not re.search(r'(?im)^X-Redirect-Marker\s*:', second)
            assert field(first, 'Max-Forwards') == '69'
            assert field(second, 'Max-Forwards') == '69'
            assert branch(first) != branch(second), 'redirect reused a branch'
            reply('b', callid, 486)
            second_ack = wait_event('b', callid, 'ACK')[0]['packet']
            for peer, invite, ack in (('a', first, first_ack), ('b', second, second_ack)):
                assert branch(ack) == branch(invite) and field(ack, 'CSeq') == '1 ACK'
                assert field(ack, 'Call-ID') == callid
                assert field(ack, 'To').endswith(f';tag=fork-{peer}')
                assert ack.splitlines()[0] == invite.splitlines()[0].replace('INVITE ', 'ACK ', 1)
            result = process.wait(timeout=16)
            assert result == 0, f'SIPp redirect scenario failed ({result})'
            trace = (OUT / 'redirect-messages.log').read_text()
            responses = re.findall(r'(?m)^SIP/2[.]0 ([2-6][0-9][0-9]) ([^\r\n]+)\r?$', trace)
            assert responses == [('486', 'Busy Here')], responses
            assert 'redirect-only-secret-marker' not in trace.lower()
            assert not re.search(r'(?im)^X-Redirect-Marker\s*:', trace)
            assert len(re.findall(r'(?m)^ACK sip:112@sip[.]lab[.]invalid SIP/2[.]0\r?$', trace)) == 1
            sent = [e['packet'] for e in control('a', 'events', callid=callid)['events']
                    if e['direction'] == 'out' and e['packet'].startswith('SIP/2.0 302 ')]
            assert len(sent) == 1 and field(sent[0], 'Contact') == '<sip:112@172.29.84.12:5060>'
            assert field(sent[0], 'X-Redirect-Marker') == 'redirect-only-secret-marker'
            for peer in PEERS:
                invites = events(peer, callid, 'INVITE')
                assert len({branch(e['packet']) for e in invites}) == 1, 'multiple logical attempts'
                assert len(events(peer, callid, 'ACK')) == 1
                assert not events(peer, callid, 'CANCEL')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=4)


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
    for name in ('serial-deny', 'serial-retry', 'sibling-cancel', 'crossed-2xx', 'all-negative'):
        check(name, lambda name=name: run_case(name))
    check('sipp-mixed-challenges', sipp_challenge)
    check('sipp-serial-unavailable', sipp_unavailable)
    check('sipp-authorized-redirect', sipp_redirect)
(OUT / 'results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
suite = ET.Element('testsuite', name='ksip-fork-faults', tests=str(len(results)), failures=str(sum(bool(r['error']) for r in results)))
for result in results:
    case = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
    if result['error']:
        ET.SubElement(case, 'failure', message='scenario failed').text = result['error']
ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
raise SystemExit(1 if any(r['error'] for r in results) else 0)
