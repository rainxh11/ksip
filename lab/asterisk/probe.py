"""Synthetic SIPp, RTP echo and captured upstream signaling assertions."""
import json
import os
import re
import socket
import struct
import subprocess
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
for pattern in ('*.log', 'results.json', 'junit.xml'):
    for old in OUT.glob(pattern):
        old.unlink()
TARGET = os.environ.get('LAB_TARGET', 'a')
assert TARGET in ('a', 'b', 'group')
PBX = {'a': '172.29.83.11', 'b': '172.29.83.12', 'group': '172.29.83.12'}[TARGET]
KSIP = ('172.29.83.10', 5060)
SOURCE = ('172.29.83.20', 5061)
RESULTS = []
CALLS = {}


def check(name, fn):
    start = time.monotonic()
    error = None
    try:
        fn()
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    else:
        print(f'PASS {name}', flush=True)
    RESULTS.append({'name': name, 'seconds': round(time.monotonic() - start, 3), 'error': error})
    return error is None


def header(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    if not match:
        raise AssertionError(f'missing {name}: {packet[:1000]}')
    return match.group(1).strip()


def health():
    deadline = time.monotonic() + 30
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        sock.settimeout(.25)
        packet = (b'OPTIONS sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/UDP 172.29.83.20:5061;branch=z9hG4bK-health;rport\r\n'
                  b'From: <sip:caller@localhost>;tag=health\r\nTo: <sip:health@localhost>\r\nCall-ID: health@lab\r\n'
                  b'CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
        while time.monotonic() < deadline:
            sock.sendto(packet, KSIP)
            try:
                if sock.recv(65535).startswith(b'SIP/2.0 200 '):
                    return
            except TimeoutError:
                pass
    raise AssertionError('KSIP health did not respond within 30 seconds')


def captures_ready():
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if all((OUT / f'{x}.pcap').exists() and (OUT / f'{x}.pcap').stat().st_size >= 24 for x in ('a', 'b')):
            return
        time.sleep(.1)
    raise AssertionError('capture sidecars did not start within 15 seconds')


def run_sipp(name):
    trace = OUT / f'{name}-messages.log'
    cmd = ['sipp', '172.29.83.10:5060', '-i', SOURCE[0], '-p', str(SOURCE[1]),
           '-sf', f'/lab/{name}.xml', '-m', '1', '-r', '1', '-timeout', '15s',
           '-timeout_error', '-nostdin', '-trace_msg', '-message_file', str(trace)]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25)
    except subprocess.TimeoutExpired as error:
        (OUT / f'{name}.log').write_text(str(error), encoding='utf-8')
        raise AssertionError(f'{name} exceeded 25 seconds') from error
    (OUT / f'{name}.log').write_text(proc.stdout, encoding='utf-8')
    assert proc.returncode == 0, f'{name} SIPp exit {proc.returncode}; see {name}.log and messages'
    assert re.search(r'Successful call\s*\|\s*\d+\s*\|\s*1\b', proc.stdout), 'expected one completed call'
    assert re.search(r'Failed call\s*\|\s*\d+\s*\|\s*0\b', proc.stdout), 'unexpected failed calls'
    ids = set(re.findall(r'(?im)^Call-ID:\s*([^\r\n]+)', trace.read_text(encoding='utf-8')))
    assert len(ids) == 1, f'expected one call ID, got {ids}'
    CALLS[name] = ids.pop().strip()


def media_echo():
    callid = 'ksip-rtp-echo@lab'
    branch = 'z9hG4bK-rtp-lab'
    sdp = ('v=0\r\no=lab 4 4 IN IP4 172.29.83.20\r\ns=KSIP synthetic echo\r\n'
           'c=IN IP4 172.29.83.20\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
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
        sip.sendto(invite, KSIP)
        deadline = time.monotonic() + 10
        final = None
        while time.monotonic() < deadline:
            packet = sip.recv(65535).decode('ascii')
            trace.append(packet)
            line = packet.split('\r\n', 1)[0]
            if line.startswith('SIP/2.0 200 '):
                final = packet
                break
            if re.match(r'SIP/2.0 [3456]', line):
                raise AssertionError(f'INVITE failed: {line}')
        assert final, 'no 200 OK to media INVITE'
        contact = header(final, 'Contact')
        match = re.search(r'<(sip:[^>]+)>', contact)
        assert match, f'invalid Contact: {contact}'
        uri = match.group(1)
        from_header, to_header = header(final, 'From'), header(final, 'To')
        route_headers = re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)
        routes = ''.join(f'Route: {route.strip()}\r\n' for route in reversed(route_headers))
        dialog = (f'From: {from_header}\r\nTo: {to_header}\r\nCall-ID: {callid}\r\n'
                  f'{routes}Max-Forwards: 70\r\n')
        ack = (f'ACK {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-media-ack;rport\r\n'
               f'{dialog}CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n').encode()
        sip.sendto(ack, KSIP)
        body = final.split('\r\n\r\n', 1)[1]
        ip_match = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', body)
        port_match = re.search(r'(?m)^m=audio (\d+)', body)
        assert ip_match and port_match, f'no audio address in SDP: {body}'
        dest = (ip_match.group(1), int(port_match.group(1)))
        assert dest[0] == PBX and dest[1] != 0, f'unexpected media endpoint {dest}'
        sample = bytes((i % 256 for i in range(160)))
        echoed = False
        for i in range(40):
            frame = struct.pack('!BBHII', 0x80, 0, i, i * 160, 0x12345678) + sample
            rtp.sendto(frame, dest)
            try:
                incoming, source = rtp.recvfrom(2048)
                if source[0] == PBX and len(incoming) >= 172 and incoming[12:172] == sample:
                    echoed = True
                    break
            except TimeoutError:
                pass
        assert echoed, 'did not receive matching PCMU RTP echo from selected PBX'
        bye = (f'BYE {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-media-bye;rport\r\n'
               f'{dialog}CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n').encode()
        sip.sendto(bye, KSIP)
        final_bye = sip.recv(65535).decode('ascii')
        trace.append(final_bye)
        assert final_bye.startswith('SIP/2.0 200 ') and 'CSeq: 2 BYE' in final_bye, final_bye
    (OUT / 'rtp-echo.log').write_text('\n---\n'.join(trace) + f'\nRTP echoed from {dest}\n', encoding='utf-8')
    CALLS['media'] = callid


def timed_packets(path):
    data = path.read_bytes()
    assert len(data) >= 24, f'empty capture {path}'
    magic = data[:4]
    order = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    assert magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'), f'unknown pcap magic {magic!r}'
    link = struct.unpack_from(order + 'I', data, 20)[0]
    offset = 24
    while offset + 16 <= len(data):
        seconds, fraction, captured = struct.unpack_from(order + 'III', data, offset)
        timestamp = seconds + fraction / (1_000_000_000 if magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1_000_000)
        start = offset + 16
        if start + captured > len(data):
            break
        frame = data[start:start + captured]
        offset = start + captured
        ipstart = {1: 14, 113: 16, 276: 20}.get(link)
        assert ipstart is not None, f'unsupported pcap link type {link}'
        if len(frame) < ipstart + 28 or frame[ipstart] >> 4 != 4:
            continue
        ihl = (frame[ipstart] & 15) * 4
        if frame[ipstart + 9] != 17 or len(frame) < ipstart + ihl + 8:
            continue
        source = socket.inet_ntoa(frame[ipstart + 12:ipstart + 16])
        destination = socket.inet_ntoa(frame[ipstart + 16:ipstart + 20])
        yield timestamp, source, destination, frame[ipstart + ihl + 8:].decode('ascii', errors='replace')


def packets(path):
    for _, source, destination, packet in timed_packets(path):
        yield source, destination, packet


def upstream_assertions():
    assert set(CALLS) == {'answer', 'reject', 'cancel', 'media'}, f'incomplete calls: {CALLS}'
    time.sleep(.5)
    selected = [(s, d, p) for s, d, p in packets(OUT / f'{TARGET}.pcap') if s == KSIP[0] and d == PBX]
    other = 'b' if TARGET == 'a' else 'a'
    unexpected = [p for s, _, p in packets(OUT / f'{other}.pcap') if s == KSIP[0] and p.startswith('INVITE ')]
    assert not unexpected, 'unexpected INVITE to the other Asterisk target'
    for name, callid in CALLS.items():
        relevant = [p for _, _, p in selected if re.search(r'(?im)^Call-ID:\s*' + re.escape(callid) + r'\s*\r?$', p)]
        invites = [p for p in relevant if p.startswith('INVITE ')]
        branches = {re.search(r'(?im)^Via:.*?;branch=([^;\s\r\n]+)', p).group(1) for p in invites}
        assert len(branches) == 1, f'{name}: expected one downstream logical INVITE branch, got {branches}'
        methods = {p.split(' ', 1)[0] for p in relevant}
        required = {'INVITE', 'ACK'} | ({'BYE'} if name in ('answer', 'media') else set()) | ({'CANCEL'} if name == 'cancel' else set())
        assert required <= methods, f'{name}: missing {required - methods}; observed {methods}'
    (OUT / 'upstream-summary.json').write_text(json.dumps({'target': TARGET, 'calls': CALLS, 'one_branch_each': True}, indent=2) + '\n')


def group_upstream_assertions():
    assert 'group' in CALLS, f'group call missing: {CALLS}'
    time.sleep(.5)
    callid = CALLS['group']
    def for_call(target):
        return [(ts, src, dst, packet) for ts, src, dst, packet in timed_packets(OUT / f'{target}.pcap')
                if re.search(r'(?im)^Call-ID:\s*' + re.escape(callid) + r'\s*\r?$', packet)]
    a, b = for_call('a'), for_call('b')
    def sent_to(rows, ip, method):
        return [(ts, packet) for ts, src, dst, packet in rows
                if src == KSIP[0] and dst == ip and packet.startswith(method + ' ')]
    first = sent_to(a, '172.29.83.11', 'INVITE')
    second = sent_to(b, '172.29.83.12', 'INVITE')
    def branches(items):
        return {re.search(r'(?im)^Via:.*?;branch=([^;\s\r\n]+)', packet).group(1) for _, packet in items}
    ab, bb = branches(first), branches(second)
    assert len(ab) == len(bb) == 1 and ab != bb, f'expected distinct single branches: {ab}, {bb}'
    failures = [ts for ts, src, dst, packet in a if src == '172.29.83.11' and dst == KSIP[0]
                and packet.startswith('SIP/2.0 503 ') and re.search(r'(?im)^CSeq:\s*1 INVITE', packet)]
    assert failures, 'Asterisk A did not send INVITE 503'
    assert min(failures) < min(ts for ts, _ in second), 'B INVITE preceded A 503'
    assert sent_to(a, '172.29.83.11', 'ACK'), 'no non-2xx ACK to A'
    assert sent_to(b, '172.29.83.12', 'ACK'), 'no 2xx ACK to B'
    assert sent_to(b, '172.29.83.12', 'BYE'), 'no BYE to B'
    (OUT / 'upstream-summary.json').write_text(json.dumps({
        'call_id': callid, 'a_branches': sorted(ab), 'b_branches': sorted(bb),
        'a_503_before_b_invite': True, 'acks_to_both': True, 'bye_to_b': True,
    }, indent=2) + '\n')


def wait_for_capture_assertions(operation):
    deadline = time.monotonic() + 5
    while True:
        try:
            operation()
            return
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.2)


def main():
    ready = check('captures-ready', captures_ready) & check('ksip-health', health)
    if ready and TARGET == 'group':
        check('sipp-group', lambda: run_sipp('group'))
        check('group-upstream-signaling', lambda: wait_for_capture_assertions(group_upstream_assertions))
    elif ready:
        for name in ('answer', 'reject', 'cancel'):
            check('sipp-' + name, lambda name=name: run_sipp(name))
        check('rtp-echo', media_echo)
        check('upstream-signaling', lambda: wait_for_capture_assertions(upstream_assertions))
    failures = sum(item['error'] is not None for item in RESULTS)
    suite = ET.Element('testsuite', name='ksip-asterisk', tests=str(len(RESULTS)), failures=str(failures))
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


