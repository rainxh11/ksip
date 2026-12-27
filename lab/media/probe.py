"""Synthetic SIPp and RTP assertions through the packaged KSIP media path."""
import json
import re
import secrets
import socket
import struct
import subprocess
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = ('172.29.92.10', 5060)
PBX = '172.29.92.11'
RELAY = ('172.29.92.12', 2223)
SOURCE = ('172.29.92.20', 5061)
CALLS = {}
MEDIA = {}
RESULTS = []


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


def header(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    assert match, f'missing {name}'
    return match.group(1).strip()


def ng(command, **fields):
    cookie = ('probe-' + secrets.token_hex(12)).encode()
    data = cookie + b' ' + json.dumps({'command': command, **fields}, separators=(',', ':')).encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(RELAY)
        sock.sendall(data)
        prefix, body = sock.recv(65535).split(b' ', 1)
    assert prefix == cookie, 'NG cookie mismatch'
    return json.loads(body)


def captures_ready():
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if all((OUT / f'{name}.pcap').exists() and (OUT / f'{name}.pcap').stat().st_size >= 24 for name in ('relay', 'asterisk')):
            return
        time.sleep(.1)
    raise AssertionError('capture sidecars did not start')


def health():
    assert ng('ping')['result'] == 'pong', 'NG ping failed'
    wire = (b'OPTIONS sip:health@localhost SIP/2.0\r\n'
            b'Via: SIP/2.0/UDP 172.29.92.20:5061;branch=z9hG4bK-health;rport\r\n'
            b'From: <sip:a@localhost>;tag=1\r\nTo: <sip:b@localhost>\r\n'
            b'Call-ID: media-health@lab.invalid\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
    deadline = time.monotonic() + 30
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        sock.settimeout(.25)
        while time.monotonic() < deadline:
            sock.sendto(wire, KSIP)
            try:
                if sock.recv(65535).startswith(b'SIP/2.0 200 '):
                    return
            except TimeoutError:
                pass
    raise AssertionError('KSIP health timeout')


def wait_removed(callid, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = ng('query', **{'call-id': callid})
        if result.get('result') == 'error' and 'unknown call-id' in result.get('error-reason', '').lower():
            return
        time.sleep(.1)
    raise AssertionError('RTPengine session remained after teardown')


def run_sipp(name, *, scenario=None, defer_removal=False):
    trace = OUT / f'{name}-messages.log'
    cmd = ['sipp', '172.29.92.10:5060', '-i', SOURCE[0], '-p', str(SOURCE[1]),
           '-sf', scenario or f'/fixtures/{name}.xml', '-m', '1', '-r', '1', '-timeout', '15s',
           '-timeout_error', '-nostdin', '-trace_msg', '-message_file', str(trace)]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25)
    except subprocess.TimeoutExpired as exc:
        (OUT / f'{name}.log').write_text(str(exc), encoding='utf-8')
        raise AssertionError('SIPp deadline exceeded') from exc
    (OUT / f'{name}.log').write_text(proc.stdout, encoding='utf-8')
    assert proc.returncode == 0, f'SIPp {name} failed; see synthetic log'
    assert re.search(r'Successful call\s*\|\s*\d+\s*\|\s*1\b', proc.stdout), 'SIPp success count'
    assert re.search(r'Failed call\s*\|\s*\d+\s*\|\s*0\b', proc.stdout), 'SIPp failure count'
    ids = {value.strip() for value in re.findall(r'(?im)^Call-ID:\s*([^\r\n]+)', trace.read_text(encoding='utf-8'))}
    assert len(ids) == 1, 'expected one synthetic Call-ID'
    CALLS[name] = ids.pop()
    if name in ('reject', 'cancel'):
        assert ng('query', **{'call-id': CALLS[name]}).get('result') == 'ok', 'session deleted before retention'
        if defer_removal:
            return
    wait_removed(CALLS[name], 36 if name in ('reject', 'cancel') else 5)


def media_echo():
    callid = 'media-echo-' + secrets.token_hex(12) + '@lab.invalid'
    branch = 'z9hG4bK-media-' + secrets.token_hex(12)
    sdp = ('v=0\r\no=probe 4 4 IN IP4 172.29.92.20\r\ns=KSIP media lab\r\n'
           'c=IN IP4 172.29.92.20\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
    common = (f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
              'From: <sip:caller@sip.lab.invalid>;tag=media\r\nTo: <sip:100@sip.lab.invalid>\r\n'
              f'Call-ID: {callid}\r\nCSeq: 1 INVITE\r\nContact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
              'Max-Forwards: 70\r\nContent-Type: application/sdp\r\n')
    invite = f'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n{common}Content-Length: {len(sdp.encode())}\r\n\r\n{sdp}'.encode()
    trace = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp:
        sip.bind(SOURCE)
        rtp.bind((SOURCE[0], 12000))
        sip.settimeout(10)
        rtp.settimeout(.15)
        def response(status, method, cseq=1):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                sip.settimeout(max(.001, deadline - time.monotonic()))
                try:
                    data, sender = sip.recvfrom(65535)
                except TimeoutError:
                    break
                assert sender == KSIP, 'SIP response bypassed KSIP'
                packet = data.decode('ascii')
                trace.append(packet)
                (OUT / 'media-responses.log').write_text('\n---\n'.join(trace), encoding='utf-8')
                if packet.startswith(f'SIP/2.0 {status} ') and header(packet, 'Call-ID') == callid and header(packet, 'CSeq') == f'{cseq} {method}':
                    return packet
                if re.match(r'SIP/2.0 [23456]', packet) and header(packet, 'Call-ID') == callid and header(packet, 'CSeq') == f'{cseq} {method}':
                    raise AssertionError('unexpected final SIP response')
            raise AssertionError('SIP response deadline')
        sip.sendto(invite, KSIP)
        final = response(200, 'INVITE')
        # Same bytes and branch must not issue another media offer.
        sip.sendto(invite, KSIP)
        repeated = response(200, 'INVITE')
        assert header(final, 'To') == header(repeated, 'To'), 'retransmission changed dialog'
        assert final.split('\r\n\r\n', 1)[1] == repeated.split('\r\n\r\n', 1)[1], 'retransmission changed SDP'
        contact = re.search(r'<(sip:[^>]+)>', header(final, 'Contact'))
        assert contact, 'missing upstream Contact'
        uri = contact.group(1)
        routes = ''.join(f'Route: {value.strip()}\r\n' for value in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)))
        assert routes, 'missing proxy Record-Route'
        dialog = (f'From: {header(final, "From")}\r\nTo: {header(final, "To")}\r\n'
                  f'Call-ID: {callid}\r\n{routes}Max-Forwards: 70\r\n')
        ack = (f'ACK {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-media-ack;rport\r\n'
               f'{dialog}CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n').encode()
        sip.sendto(ack, KSIP)
        body = final.split('\r\n\r\n', 1)[1]
        length = header(final, 'Content-Length')
        assert int(length) == len(body.encode()), 'answer Content-Length mismatch'
        ip_match = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', body)
        port_match = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0', body)
        assert ip_match and port_match, 'missing answer SDP audio endpoint'
        dest = (ip_match.group(1), int(port_match.group(1)))
        assert dest[0] == RELAY[0] and 30000 <= dest[1] <= 30100, 'answer SDP did not anchor RTP at relay'
        query = ng('query', **{'call-id': callid})
        assert query.get('result') == 'ok' and query.get('tags'), 'live relay session missing'
        def echo(sample, sequence):
            for i in range(sequence, sequence + 40):
                frame = struct.pack('!BBHII', 0x80, 0, i, i * 160, 0x12345678) + sample
                rtp.sendto(frame, dest)
                try:
                    incoming, sender = rtp.recvfrom(2048)
                    if sender == dest and len(incoming) >= 172 and incoming[0] >> 6 == 2 and incoming[1] & 0x7f == 0 and incoming[12:172] == sample:
                        return
                except TimeoutError:
                    pass
            raise AssertionError('no matching PCMU echo from original relay endpoint')
        before = bytes((i % 256 for i in range(160)))
        echo(before, 0)
        CALLS['media'] = callid
        MEDIA.update({'before': before, 'endpoint': dest, 'refresh_attempted': True})
        # This profile rejects SDP refreshes locally; the established target,
        # dialog tags and loose route set must still describe a valid request.
        refresh_branch = 'z9hG4bK-media-refresh-' + secrets.token_hex(12)
        refresh_via = f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={refresh_branch};rport\r\n'
        refresh_sdp = sdp.replace('o=probe 4 4 ', 'o=probe 4 5 ')
        refresh = (f'INVITE {uri} SIP/2.0\r\n{refresh_via}{dialog}CSeq: 2 INVITE\r\n'
                   f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\nContent-Type: application/sdp\r\n'
                   f'Content-Length: {len(refresh_sdp.encode())}\r\n\r\n{refresh_sdp}').encode()
        sip.sendto(refresh, KSIP)
        rejected = response(488, 'INVITE', 2)
        assert header(rejected, 'From') == header(final, 'From'), 'rejection changed local dialog tag'
        assert header(rejected, 'To') == header(final, 'To'), 'rejection changed remote dialog tag'
        assert re.search(r'(?i)\bbranch=([^;\s,]+)', header(rejected, 'Via')).group(1) == refresh_branch, 'rejection changed transaction branch'
        rejected_ack = (f'ACK {uri} SIP/2.0\r\n{refresh_via}{dialog}CSeq: 2 ACK\r\n'
                        'Content-Length: 0\r\n\r\n').encode()
        sip.sendto(rejected_ack, KSIP)
        requests_log = OUT / 'media-refresh-requests.log'
        requests_log.write_text(refresh.decode('ascii') + '\n---\n' + rejected_ack.decode('ascii'), encoding='utf-8')
        preserved = ng('query', **{'call-id': callid})
        assert preserved.get('result') == 'ok', 'refresh failure deleted established relay session'
        assert set(preserved.get('tags', {})) == set(query['tags']), 'refresh failure changed relay dialog tags'
        after = secrets.token_bytes(160)
        assert after != before, 'post-failure PCMU payload must be distinct'
        echo(after, 1000)
        MEDIA['after'] = after
        update_branch = 'z9hG4bK-media-update-' + secrets.token_hex(12)
        update_sdp = sdp.replace('o=probe 4 4 ', 'o=probe 4 6 ')
        update = (f'UPDATE {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={update_branch};rport\r\n'
                  f'{dialog}CSeq: 3 UPDATE\r\nContact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
                  f'Content-Type: application/sdp\r\nContent-Length: {len(update_sdp.encode())}\r\n\r\n{update_sdp}').encode()
        with requests_log.open('a', encoding='utf-8') as log:
            log.write('\n---\n' + update.decode('ascii'))
        MEDIA['update_attempted'] = True
        sip.sendto(update, KSIP)
        update_rejected = response(488, 'UPDATE', 3)
        assert header(update_rejected, 'From') == header(final, 'From'), 'UPDATE rejection changed local dialog tag'
        assert header(update_rejected, 'To') == header(final, 'To'), 'UPDATE rejection changed remote dialog tag'
        assert re.search(r'(?i)\bbranch=([^;\s,]+)', header(update_rejected, 'Via')).group(1) == update_branch, 'UPDATE rejection changed transaction branch'
        preserved = ng('query', **{'call-id': callid})
        assert preserved.get('result') == 'ok', 'UPDATE failure deleted established relay session'
        assert set(preserved.get('tags', {})) == set(query['tags']), 'UPDATE failure changed relay dialog tags'
        after_update = secrets.token_bytes(160)
        assert after_update not in (before, after), 'post-UPDATE PCMU payload must be distinct'
        echo(after_update, 2000)
        MEDIA['after_update'] = after_update
        bye = (f'BYE {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-media-bye;rport\r\n'
               f'{dialog}CSeq: 4 BYE\r\nContent-Length: 0\r\n\r\n').encode()
        sip.sendto(bye, KSIP)
        response(200, 'BYE', 4)
        MEDIA['completed'] = True
    (OUT / 'media-responses.log').write_text('\n---\n'.join(trace), encoding='utf-8')
    wait_removed(callid)


def packets(path):
    data = path.read_bytes()
    assert len(data) >= 24, 'missing capture'
    magic = data[:4]
    order = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    assert magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'), 'unknown pcap format'
    link = struct.unpack_from(order + 'I', data, 20)[0]
    ipstart = {1: 14, 113: 16, 276: 20}.get(link)
    assert ipstart is not None, f'unsupported link type {link}'
    offset = 24
    fragments = {}
    while offset + 16 <= len(data):
        seconds, micros = struct.unpack_from(order + 'II', data, offset)
        timestamp = seconds + micros / (1_000_000_000 if magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1_000_000)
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
        total = struct.unpack_from('!H', frame, ipstart + 2)[0]
        if total < ihl or len(frame) < ipstart + total:
            continue
        flags = struct.unpack_from('!H', frame, ipstart + 6)[0]
        fragment_offset = (flags & 0x1fff) * 8
        more = bool(flags & 0x2000)
        payload = frame[ipstart + ihl:ipstart + total]
        if fragment_offset or more:
            ident = struct.unpack_from('!H', frame, ipstart + 4)[0]
            key = (src, dst, ident)
            parts, end = fragments.get(key, ({}, None))
            assert fragment_offset not in parts or parts[fragment_offset] == payload, 'conflicting IP fragments'
            parts[fragment_offset] = payload
            if not more:
                end = fragment_offset + len(payload)
            fragments[key] = (parts, end)
            assert len(fragments) <= 256, 'too many partial IP fragments'
            if end is None:
                continue
            assembled = bytearray()
            for position, part in sorted(parts.items()):
                if position != len(assembled):
                    break
                assembled.extend(part)
            if len(assembled) != end:
                continue
            payload = bytes(assembled)
            del fragments[key]
        if len(payload) < 8:
            continue
        sport, dport, length = struct.unpack_from('!HHH', payload)
        if length < 8 or length > len(payload):
            continue
        yield src, dst, sport, dport, payload[8:length], timestamp


def refresh_isolation_assertions():
    assert MEDIA.get('refresh_attempted'), 'media call did not reach the refresh attempt'
    downstream = []
    upstream = []
    for src, dst, _, _, packet, _ in packets(OUT / 'asterisk.pcap'):
        if (src, dst) not in ((KSIP[0], PBX), (PBX, KSIP[0])):
            continue
        text = packet.decode('ascii')
        if header(text, 'Call-ID') != CALLS['media']:
            continue
        cseq = header(text, 'CSeq')
        if src == KSIP[0]:
            downstream.append((text.split('\r\n', 1)[0], cseq))
        else:
            upstream.append((text.split('\r\n', 1)[0], cseq))
    leaked = [item for item in downstream if item[1] in ('2 INVITE', '2 ACK', '3 UPDATE')]
    leaked.extend(item for item in upstream if item[1] == '3 UPDATE')
    assert not leaked, f'locally rejected refresh traffic reached Asterisk: {leaked}'
    assert any(line.startswith('INVITE ') and cseq == '1 INVITE' for line, cseq in downstream), 'capture missed original downstream INVITE'
    assert any(line.startswith('ACK ') and cseq == '1 ACK' for line, cseq in downstream), 'capture missed original downstream ACK'
    assert MEDIA.get('update_attempted'), 'media call did not reach the UPDATE attempt'
    assert MEDIA.get('completed'), 'refresh/UPDATE media call did not finish'
    assert any(line.startswith('BYE ') and cseq == '4 BYE' for line, cseq in downstream), 'capture missed post-refresh BYE'
    assert any(line.startswith('SIP/2.0 200 ') and cseq == '4 BYE' for line, cseq in upstream), 'capture missed post-refresh BYE/200'


def capture_assertions():
    assert set(CALLS) == {'answer', 'reject', 'cancel', 'media'}, 'incomplete scenarios'
    relay_packets = list(packets(OUT / 'relay.pcap'))
    sip_packets = list(packets(OUT / 'asterisk.pcap'))
    requests = []
    replies = {}
    for src, dst, sport, dport, data, timestamp in relay_packets:
        if src == KSIP[0] and dst == RELAY[0] and dport == RELAY[1]:
            try:
                cookie, body = data.split(b' ', 1)
                payload = json.loads(body)
                if isinstance(payload, dict) and payload.get('command') in ('offer', 'answer', 'delete'):
                    requests.append((cookie, payload, timestamp))
            except (ValueError, UnicodeDecodeError):
                pass
        elif src == RELAY[0] and dst == KSIP[0] and sport == RELAY[1]:
            try:
                cookie, body = data.split(b' ', 1)
                replies[cookie] = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                pass
    summary = {}
    for name, callid in CALLS.items():
        operations = [(cookie, item, timestamp) for cookie, item, timestamp in requests if item.get('call-id') == callid]
        names = [item['command'] for _, item, _ in operations]
        expected = ['offer', 'answer', 'delete'] if name in ('answer', 'media') else ['offer', 'delete']
        assert names == expected, f'{name}: NG operations {names}, expected {expected}'
        assert len({cookie for cookie, _, _ in operations}) == len(operations), 'operation cookies reused'
        assert all(replies.get(cookie, {}).get('result') == 'ok' for cookie, _, _ in operations), f'{name}: NG response missing/failure'
        forwarded = []
        final_times = []
        for src, dst, _, _, packet, timestamp in sip_packets:
            if src == PBX and dst == KSIP[0] and packet.startswith((b'SIP/2.0 486 ', b'SIP/2.0 487 ')):
                response = packet.decode('ascii')
                if header(response, 'Call-ID') == callid and header(response, 'CSeq').endswith(' INVITE'):
                    final_times.append(timestamp)
            if src != KSIP[0] or dst != PBX or not packet.startswith(b'INVITE '):
                continue
            text = packet.decode('ascii')
            if header(text, 'Call-ID') == callid:
                forwarded.append(text)
        assert forwarded, f'{name}: no downstream INVITE captured'
        branches = {re.search(r'(?i)\bbranch=([^;\s,]+)', header(packet, 'Via')).group(1) for packet in forwarded}
        assert len(branches) == 1, f'{name}: duplicate logical downstream INVITE branch'
        for packet in forwarded:
            body = packet.split('\r\n\r\n', 1)[1]
            assert int(header(packet, 'Content-Length')) == len(body.encode()), 'offer Content-Length mismatch'
            assert re.search(r'(?m)^c=IN IP4 172\.29\.92\.12\r?$', body), 'downstream offer did not advertise relay'
            port = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0', body)
            assert port and 30000 <= int(port.group(1)) <= 30100, 'downstream offer relay port outside grant'
        summary[name] = {'call_id': callid, 'ng_operations': names, 'invite_branches': sorted(branches)}
        if name in ('reject', 'cancel'):
            assert final_times, f'{name}: missing negative final in capture'
            elapsed = operations[-1][2] - min(final_times)
            assert 31 <= elapsed <= 36, f'{name}: delete after {elapsed:.3f}s'
            summary[name]['final_to_delete_seconds'] = round(elapsed, 3)
    legs = [(SOURCE[0], RELAY[0]), (RELAY[0], PBX), (PBX, RELAY[0]), (RELAY[0], SOURCE[0])]
    original_ports = {}
    for phase in ('before', 'after', 'after_update'):
        assert phase in MEDIA, f'missing {phase} media evidence'
        rtp = [(s, d, sp, dp) for s, d, sp, dp, data, _ in relay_packets
               if len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 0x7f == 0 and data[12:172] == MEDIA[phase]]
        for src, dst in legs:
            ports = {(sp, dp) for s, d, sp, dp in rtp if s == src and d == dst and (30000 <= sp <= 30100 or 30000 <= dp <= 30100)}
            assert ports, f'{phase}: missing RTP relay leg {src}->{dst}'
            if phase == 'before':
                original_ports[(src, dst)] = ports
            else:
                assert ports == original_ports[(src, dst)], f'{phase}: RTP endpoints changed on {src}->{dst}'
        assert any(s == SOURCE[0] and d == RELAY[0] and dp == MEDIA['endpoint'][1] for s, d, _, dp in rtp), f'{phase}: media did not use original answer port'
        assert any(s == RELAY[0] and d == SOURCE[0] and sp == MEDIA['endpoint'][1] for s, d, sp, _ in rtp), f'{phase}: echo did not use original answer port'
    refresh_isolation_assertions()
    summary['media']['rejected_refreshes'] = ['2 INVITE / 2 ACK', '3 UPDATE']
    summary['media']['preserved_relay_endpoint'] = list(MEDIA['endpoint'])
    summary['media']['rtp_payload_phases'] = ['before', 'after', 'after_update']
    (OUT / 'capture-summary.json').write_text(json.dumps({'calls': summary, 'rtp_legs': legs}, indent=2) + '\n', encoding='utf-8')


def wait_capture(assertions=capture_assertions):
    deadline = time.monotonic() + 5
    while True:
        try:
            assertions()
            return
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.2)


def main():
    ready = case('capture-ready', captures_ready) & case('readiness', health)
    if ready:
        for name in ('answer', 'reject', 'cancel'):
            case('sipp-' + name, lambda name=name: run_sipp(name))
        case('bidirectional-rtp-and-retransmit', media_echo)
        case('rejected-refresh-downstream-isolation', lambda: wait_capture(refresh_isolation_assertions))
        case('capture-and-ng-lifecycle', wait_capture)
    failures = sum(item['error'] is not None for item in RESULTS)
    suite = ET.Element('testsuite', name='ksip-media', tests=str(len(RESULTS)), failures=str(failures))
    for item in RESULTS:
        node = ET.SubElement(suite, 'testcase', name=item['name'], time=str(item['seconds']))
        if item['error']:
            ET.SubElement(node, 'failure', message='assertion failed').text = item['error']
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    (OUT / 'results.json').write_text(json.dumps(RESULTS, indent=2) + '\n', encoding='utf-8')
    print(f'RESULT tests={len(RESULTS)} failures={failures}', flush=True)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
