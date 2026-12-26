"""Real KSIP/NG fault acceptance with independent wire and relay-state evidence."""
import json
import re
import secrets
import select
import socket
import struct
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
KSIP = ('172.29.105.10', 5060)
SOURCE = ('172.29.105.20', 5061)
FORWARDER = ('172.29.105.12', 9000)
RELAY = ('172.29.105.13', 2223)
PEER = ('172.29.105.11', 9000)
URI = 'sip:100@sip.lab.invalid'
CALLS = {}
RESULTS = []
QUERIES = []
TRACE = []
SAMPLE = secrets.token_bytes(160)


def case(name, fn):
    started = time.monotonic()
    error = None
    try:
        fn()
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    else:
        print(f'PASS {name}', flush=True)
    RESULTS.append({'name': name, 'seconds': round(time.monotonic() - started, 3), 'error': error})
    return error is None


def field(text, name):
    found = re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', text)
    assert len(found) == 1, f'invalid {name}'
    return found[0].strip()


def control(target, **request):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(json.dumps(request).encode(), target)
        data, sender = sock.recvfrom(16385)
    assert sender == target and len(data) <= 16384, 'control reply invalid'
    result = json.loads(data)
    assert result.get('ok'), 'fixture control failed'
    return result


def ng(command, callid=None):
    cookie = ('probe-' + secrets.token_hex(12)).encode()
    payload = {'command': command}
    if callid:
        payload['call-id'] = callid
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(cookie + b' ' + json.dumps(payload).encode(), RELAY)
        data, sender = sock.recvfrom(16385)
    prefix, body = data.split(b' ', 1)
    assert sender == RELAY and prefix == cookie and len(data) <= 16384, 'real NG reply invalid'
    result = json.loads(body)
    if command == 'query':
        QUERIES.append({'call_id': callid, 'result': result.get('result'), 'has_tags': bool(result.get('tags')),
                        'error_reason': result.get('error-reason'), 'time': time.time()})
        (OUT / 'relay-queries.json').write_text(json.dumps(QUERIES, indent=2) + '\n', encoding='utf-8')
    return result


def absent(callid):
    result = ng('query', callid)
    return result.get('result') == 'error' and 'unknown call-id' in result.get('error-reason', '').lower()


def wait_removed(callid):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if absent(callid):
            return
        time.sleep(.1)
    raise AssertionError('real RTPengine still owns the failed/ended call')


def request(method, callid, branch, to='<sip:100@sip.lab.invalid>', uri=URI, cseq=1, route='', body=''):
    content_type = 'Content-Type: application/sdp\r\n' if body else ''
    return (f'{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag=fault-client\r\nTo: {to}\r\nCall-ID: {callid}\r\n'
            f'CSeq: {cseq} {method}\r\nContact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{route}Max-Forwards: 70\r\n{content_type}Content-Length: {len(body.encode())}\r\n\r\n{body}').encode()


def offer_sdp():
    return (f'v=0\r\no=probe 1 1 IN IP4 {SOURCE[0]}\r\ns=NG fault lab\r\nc=IN IP4 {SOURCE[0]}\r\n'
            't=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')


def receive(sock, callid, method, cseq, deadline):
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], min(.1, max(0, deadline - time.monotonic())))[0]:
            continue
        data, sender = sock.recvfrom(16385)
        assert sender == KSIP and len(data) <= 16384, 'SIP response bypassed KSIP or exceeded bound'
        text = data.decode('ascii')
        TRACE.append(text)
        (OUT / 'sip-responses.log').write_text('\n---\n'.join(TRACE), encoding='utf-8')
        if field(text, 'Call-ID') == callid and field(text, 'CSeq') == f'{cseq} {method}' and re.match(r'SIP/2.0 [23456]', text):
            return text
    raise AssertionError(f'bounded {method} final response deadline')


def health(sock):
    callid = 'fault-health-' + secrets.token_hex(8) + '@lab.invalid'
    sock.sendto(request('OPTIONS', callid, 'z9hG4bK-' + secrets.token_hex(8), uri='sip:health@localhost'), KSIP)
    final = receive(sock, callid, 'OPTIONS', 1, time.monotonic() + 2)
    assert final.startswith('SIP/2.0 200 '), 'native health failed during relay faults'


def readiness():
    deadline = time.monotonic() + 25
    last = None
    while time.monotonic() < deadline:
        try:
            assert all((OUT / f'{name}.pcap').exists() and (OUT / f'{name}.pcap').stat().st_size >= 24
                       for name in ('relay', 'forwarder', 'peer')), 'capture not ready'
            assert ng('ping').get('result') == 'pong', 'real relay not ready'
            control(FORWARDER, action='status')
            control(PEER, action='status')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(SOURCE)
                health(sock)
            return
        except (OSError, AssertionError) as exc:
            last = exc
            time.sleep(.1)
    raise AssertionError(f'readiness deadline: {last}')


def operations(callid):
    return [event for event in control(FORWARDER, action='status')['events'] if event['call_id'] == callid]


def wait_operations(callid, count):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        found = operations(callid)
        if len(found) >= count:
            return found
        time.sleep(.1)
    raise AssertionError('native cleanup did not reach NG forwarder')


def failed_call(mode):
    callid = 'fault-' + mode + '-' + secrets.token_hex(8) + '@lab.invalid'
    branch = 'z9hG4bK-fault-' + secrets.token_hex(8)
    control(FORWARDER, action='configure', call_id=callid, mode=mode)
    CALLS[mode] = {'call_id': callid}
    wire = request('INVITE', callid, branch, body=offer_sdp())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip:
        sip.bind(SOURCE)
        started = time.monotonic()
        sip.sendto(wire, KSIP)
        # Retransmission while NG work is pending must reuse that native work.
        time.sleep(.25)
        sip.sendto(wire, KSIP)
        final = receive(sip, callid, 'INVITE', 1, started + 4)
        elapsed = time.monotonic() - started
        assert final.startswith('SIP/2.0 500 '), 'initial media failure must return native 500'
        assert elapsed < 4, 'initial media failure exceeded bound'
        sip.sendto(wire, KSIP)
        repeated = receive(sip, callid, 'INVITE', 1, time.monotonic() + 2)
        assert repeated == final, 'failed INVITE retransmission changed final response'
        sip.sendto(request('ACK', callid, branch, to=field(final, 'To')), KSIP)
        health(sip)
    events = wait_operations(callid, 2)
    assert [event['command'] for event in events] == ['offer', 'delete'], 'offer was replayed or cleanup missing'
    assert len({event['cookie'] for event in events}) == 2, 'operation cookie reused'
    if mode == 'lost-offer-reply':
        assert events[0]['allocation_confirmed'] and events[0]['result'] == 'ok' and not events[0]['reply_forwarded'], 'offer reply was not lost after allocation'
        assert events[1]['result'] == 'ok' and events[1]['reply_forwarded'], 'real cleanup delete was not confirmed'
    else:
        assert all(event['destination_port'] == 2224 and event.get('network_error') and not event['reply_forwarded'] for event in events), 'unavailable destination was not exercised'
    wait_removed(callid)
    assert not [event for event in control(PEER, action='status')['events'] if event['call_id'] == callid], 'failed media call reached downstream peer'
    CALLS[mode].update({'final': 500, 'final_seconds': round(elapsed, 3), 'operations': [event['command'] for event in events], 'removed': True})


def recovery():
    callid = 'fault-recovery-' + secrets.token_hex(8) + '@lab.invalid'
    control(FORWARDER, action='configure', call_id=callid, mode='pass')
    CALLS['recovery'] = {'call_id': callid}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp:
        sip.bind(SOURCE)
        rtp.bind((SOURCE[0], 12000))
        rtp.settimeout(.1)
        sip.sendto(request('INVITE', callid, 'z9hG4bK-' + secrets.token_hex(8), body=offer_sdp()), KSIP)
        final = receive(sip, callid, 'INVITE', 1, time.monotonic() + 5)
        assert final.startswith('SIP/2.0 200 '), 'new call did not recover after relay faults'
        contact = re.search(r'<(sip:[^>]+)>', field(final, 'Contact'))
        assert contact, 'missing recovery remote target'
        uri = contact.group(1)
        route = ''.join(f'Route: {value.strip()}\r\n' for value in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)))
        assert route, 'recovery call omitted proxy route set'
        body = final.split('\r\n\r\n', 1)[1]
        assert int(field(final, 'Content-Length')) == len(body.encode()), 'answer length mismatch'
        assert re.search(r'(?m)^c=IN IP4 172\.29\.105\.13\r?$', body), 'answer bypasses relay'
        port = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\r|\s|$)', body)
        assert port and 30000 <= int(port.group(1)) <= 30100, 'answer relay port invalid'
        endpoint = (RELAY[0], int(port.group(1)))
        sip.sendto(request('ACK', callid, 'z9hG4bK-' + secrets.token_hex(8), to=field(final, 'To'), uri=uri, route=route), KSIP)
        assert ng('query', callid).get('result') == 'ok', 'recovered session missing'
        for sequence in range(40):
            rtp.sendto(struct.pack('!BBHII', 0x80, 0, sequence, sequence * 160, 0x12345678) + SAMPLE, endpoint)
            try:
                data, sender = rtp.recvfrom(2048)
                if sender == endpoint and len(data) >= 172 and data[12:172] == SAMPLE:
                    break
            except TimeoutError:
                pass
        else:
            raise AssertionError('no real recovery PCMU echo through relay')
        sip.sendto(request('BYE', callid, 'z9hG4bK-' + secrets.token_hex(8), to=field(final, 'To'), uri=uri, cseq=2, route=route), KSIP)
        assert receive(sip, callid, 'BYE', 2, time.monotonic() + 3).startswith('SIP/2.0 200 '), 'recovery BYE failed'
    events = wait_operations(callid, 3)
    assert [event['command'] for event in events] == ['offer', 'answer', 'delete'], 'recovery operation replay or cleanup failure'
    assert all(event['result'] == 'ok' and event['reply_forwarded'] for event in events), 'recovery NG operation failed'
    wait_removed(callid)
    CALLS['recovery'].update({'final': 200, 'relay_endpoint': endpoint, 'removed': True})


def packets(name):
    data = (OUT / f'{name}.pcap').read_bytes()
    assert len(data) >= 24 and data[:4] == b'\xd4\xc3\xb2\xa1', f'{name}: invalid capture header'
    assert struct.unpack_from('<I', data, 20)[0] == 1, 'capture is not Ethernet'
    position = 24
    fragments = {}
    while position + 16 <= len(data):
        seconds, micros, captured, original = struct.unpack_from('<IIII', data, position)
        assert captured == original and captured <= 65535, 'truncated captured frame'
        position += 16
        if position + captured > len(data):
            raise AssertionError('capture writer has an incomplete trailing frame')
        frame = data[position:position + captured]
        position += captured
        if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[14] >> 4 != 4:
            continue
        ihl = (frame[14] & 15) * 4
        if frame[23] != 17:
            continue
        total = struct.unpack_from('!H', frame, 16)[0]
        assert ihl >= 20 and total >= ihl and len(frame) >= 14 + total, 'invalid captured IPv4 length'
        src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
        payload = frame[14 + ihl:14 + total]
        flags = struct.unpack_from('!H', frame, 20)[0]
        offset, more = (flags & 0x1fff) * 8, bool(flags & 0x2000)
        if offset or more:
            key = (src, dst, struct.unpack_from('!H', frame, 18)[0])
            parts, end = fragments.get(key, ({}, None))
            assert offset not in parts or parts[offset] == payload, 'conflicting captured IP fragments'
            parts[offset] = payload
            if not more:
                end = offset + len(payload)
            fragments[key] = (parts, end)
            assert len(fragments) <= 32, 'capture fragment bound exceeded'
            if end is None:
                continue
            assembled = bytearray()
            for start, part in sorted(parts.items()):
                if start != len(assembled):
                    break
                assembled.extend(part)
            if len(assembled) != end:
                continue
            payload = bytes(assembled)
            del fragments[key]
        assert len(payload) >= 8, 'captured UDP header incomplete'
        sport, dport, length = struct.unpack_from('!HHH', payload)
        assert 8 <= length <= len(payload), 'captured UDP payload incomplete'
        yield src, dst, sport, dport, payload[8:length], seconds + micros / 1_000_000
    assert position == len(data), 'capture has incomplete trailing record'
    assert not fragments, 'capture has incomplete IP fragment sets'


def exchanges(wire, source, destination, port):
    requests, replies = [], {}
    for src, dst, sport, dport, data, stamp in wire:
        if (src, dst, dport) != (source, destination, port) and (src, dst, sport) != (destination, source, port):
            continue
        try:
            cookie, body = data.split(b' ', 1)
            value = json.loads(body)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(value, dict):
            continue
        if src == source and value.get('command') in ('offer', 'answer', 'delete'):
            requests.append((cookie, value, stamp))
        elif src == destination:
            replies[cookie] = value
    return requests, replies


def capture_assertions():
    assert set(CALLS) == {'lost-offer-reply', 'unavailable', 'recovery'}, 'incomplete fault scenarios'
    host = list(packets('forwarder'))
    relay = list(packets('relay'))
    peer = list(packets('peer'))
    host_requests, host_replies = exchanges(host, KSIP[0], FORWARDER[0], 2223)
    relay_requests, relay_replies = exchanges(relay, FORWARDER[0], RELAY[0], 2223)
    closed_requests, _ = exchanges(relay, FORWARDER[0], RELAY[0], 2224)
    summary = {}
    for mode, call in CALLS.items():
        callid = call['call_id']
        native = [(cookie, value, stamp) for cookie, value, stamp in host_requests if value.get('call-id') == callid]
        actual = [(cookie, value, stamp) for cookie, value, stamp in relay_requests if value.get('call-id') == callid]
        expected = ['offer', 'answer', 'delete'] if mode == 'recovery' else ['offer', 'delete']
        assert [value['command'] for _, value, _ in native] == expected, f'{mode}: native NG replay or missing operation'
        assert len({cookie for cookie, _, _ in native}) == len(native), 'native NG cookies reused'
        actual_expected = [] if mode == 'unavailable' else expected
        assert [value['command'] for _, value, _ in actual] == actual_expected, f'{mode}: unexpected real relay allocation or teardown'
        if mode == 'unavailable':
            unavailable = [(cookie, value) for cookie, value, _ in closed_requests if value.get('call-id') == callid]
            assert [value['command'] for _, value in unavailable] == expected, 'unavailable NG destination was not on wire'
            assert all(cookie not in host_replies for cookie, _, _ in native), 'unavailable endpoint produced an NG reply'
        else:
            assert [cookie for cookie, _, _ in native] == [cookie for cookie, _, _ in actual], 'forwarder changed operation identity'
            assert all(relay_replies.get(cookie, {}).get('result') == 'ok' for cookie, _, _ in actual), f'{mode}: actual relay did not confirm operations'
            if mode == 'lost-offer-reply':
                assert native[0][0] not in host_replies, 'successful offer reply reached KSIP despite fault'
                assert host_replies.get(native[1][0], {}).get('result') == 'ok', 'cleanup reply did not reach KSIP'
                assert actual[0][2] < actual[1][2], 'cleanup preceded the actual offer'
                witnessed = False
                for src, dst, _, dport, data, stamp in relay:
                    if (src, dst, dport) != (FORWARDER[0], RELAY[0], 2223):
                        continue
                    cookie, body = data.split(b' ', 1)
                    value = json.loads(body)
                    if value.get('command') == 'query' and value.get('call-id') == callid:
                        reply = relay_replies.get(cookie, {})
                        if reply.get('result') == 'ok' and reply.get('tags') and actual[0][2] < stamp < actual[1][2]:
                            witnessed = True
                assert witnessed, 'independent capture missed real allocated-session query before cleanup'
            else:
                assert all(host_replies.get(cookie, {}).get('result') == 'ok' for cookie, _, _ in native), 'recovery NG reply was lost'
        downstream = []
        for src, dst, _, dport, data, _ in peer:
            if (src, dst, dport) != (KSIP[0], PEER[0], 5060):
                continue
            text = data.decode('ascii')
            if field(text, 'Call-ID') == callid:
                downstream.append(text)
        if mode != 'recovery':
            assert not downstream, f'{mode}: failed offer sent SIP downstream: {[text.splitlines()[0] for text in downstream]}'
        else:
            assert [text.split(' ', 1)[0] for text in downstream] == ['INVITE', 'ACK', 'BYE'], 'recovery signaling order or duplicate branch'
            assert any(src == PEER[0] and dst == KSIP[0] and data.startswith(b'SIP/2.0 200 ') and field(data.decode('ascii'), 'Call-ID') == callid and field(data.decode('ascii'), 'CSeq') == '2 BYE'
                       for src, dst, _, _, data, _ in peer), 'independent capture missed recovery BYE/200'
        summary[mode] = {'call_id': callid, 'native_ng': expected, 'actual_relay_ng': actual_expected,
                         'downstream_methods': [text.split(' ', 1)[0] for text in downstream]}
    legs = [(SOURCE[0], RELAY[0]), (RELAY[0], PEER[0]), (PEER[0], RELAY[0]), (RELAY[0], SOURCE[0])]
    media = [(s, d, sp, dp) for s, d, sp, dp, data, _ in relay
             if len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 0x7f == 0 and data[12:172] == SAMPLE]
    for src, dst in legs:
        assert any(s == src and d == dst and (30000 <= sp <= 30100 or 30000 <= dp <= 30100) for s, d, sp, dp in media), f'recovery RTP leg missing: {src}->{dst}'
    (OUT / 'capture-summary.json').write_text(json.dumps({'calls': summary, 'rtp_legs': legs}, indent=2) + '\n', encoding='utf-8')


def wait_capture():
    deadline = time.monotonic() + 4
    while True:
        try:
            capture_assertions()
            return
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)


def no_leaks():
    assert len(CALLS) == 3 and all(call.get('removed') for call in CALLS.values()), 'scenario cleanup did not complete'
    assert all(absent(call['call_id']) for call in CALLS.values()), 'actual relay leaked a call'


def main():
    if case('readiness', readiness):
        case('lost-offer-reply-after-real-allocation', lambda: failed_call('lost-offer-reply'))
        case('unavailable-ng-destination', lambda: failed_call('unavailable'))
        case('new-call-recovers-with-real-rtp', recovery)
        case('independent-wire-assertions', wait_capture)
        case('no-real-relay-leaks', no_leaks)
    failures = sum(result['error'] is not None for result in RESULTS)
    (OUT / 'results.json').write_text(json.dumps(RESULTS, indent=2) + '\n', encoding='utf-8')
    (OUT / 'calls.json').write_text(json.dumps(CALLS, indent=2) + '\n', encoding='utf-8')
    suite = ET.Element('testsuite', name='ksip-media-fault', tests=str(len(RESULTS)), failures=str(failures))
    for result in RESULTS:
        node = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
        if result['error']:
            ET.SubElement(node, 'failure', message='assertion failed').text = result['error']
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    print(f'RESULT tests={len(RESULTS)} failures={failures}', flush=True)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
