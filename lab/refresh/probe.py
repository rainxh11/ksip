"""One synthetic re-INVITE call with capture-based SIP assertions."""
import json
import re
import socket
import struct
import subprocess
import time
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = '172.29.83.10'
PBX = '172.29.83.11'
SOURCE = ('172.29.83.20', 5061)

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



def header(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    assert match, f'missing {name}'
    return match.group(1).strip()


def main():
    deadline = time.monotonic() + 30
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        sock.settimeout(.2)
        packet = (b'OPTIONS sip:health@localhost SIP/2.0\r\nVia: SIP/2.0/UDP 172.29.83.20:5061;branch=z9hG4bK-health;rport\r\n'
                  b'From: <sip:caller@localhost>;tag=health\r\nTo: <sip:health@localhost>\r\nCall-ID: health@lab\r\n'
                  b'CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
        while time.monotonic() < deadline:
            try:
                sock.sendto(packet, (KSIP, 5060))
                if sock.recv(65535).startswith(b'SIP/2.0 200 '): break
            except (TimeoutError, OSError): pass
        else: raise AssertionError('KSIP health timeout')
    while time.monotonic() < deadline:
        if (OUT / 'refresh.pcap').exists() and (OUT / 'refresh.pcap').stat().st_size >= 24: break
        time.sleep(.1)
    else: raise AssertionError('capture not ready')
    trace = OUT / 'sipp-messages.log'
    command = ['sipp', f'{KSIP}:5060', '-i', SOURCE[0], '-p', str(SOURCE[1]), '-sf', '/lab/reinvite.xml',
               '-m', '1', '-r', '1', '-timeout', '15s', '-timeout_error', '-nostdin',
               '-trace_msg', '-message_file', str(trace)]
    try:
        run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25)
    except subprocess.TimeoutExpired as e:
        (OUT / 'sipp.log').write_text(str(e), encoding='utf-8')
        raise AssertionError('SIPp timed out') from e
    (OUT / 'sipp.log').write_text(run.stdout, encoding='utf-8')
    assert run.returncode == 0, f'SIPp exit {run.returncode}; see messages and log'
    assert re.search(r'Successful call\s*\|\s*\d+\s*\|\s*1\b', run.stdout), 'one call did not succeed'
    assert re.search(r'Failed call\s*\|\s*\d+\s*\|\s*0\b', run.stdout), 'unexpected failed calls'
    content = trace.read_text(encoding='utf-8')
    ids = set(re.findall(r'(?im)^Call-ID:\s*([^\r\n]+)', content))
    assert len(ids) == 1, f'unexpected Call-IDs: {ids}'
    callid = ids.pop().strip()
    blocks = re.split(r'(?m)^-{10,} ', content)
    sent = [b for b in blocks if re.search(r'(?m)^UDP message sent', b)]
    reinvites = [b for b in sent if re.search(r'(?m)^CSeq:\s*2 INVITE\s*$', b)]
    assert reinvites, 'missing client re-INVITE'
    for packet in reinvites:
        assert re.search(r'(?im)^Route:\s*<sip:172\.29\.83\.10:5060;lr>', packet), 'missing proxy route on re-INVITE'
        assert re.search(r'(?im)^Contact:\s*<sip:caller@172\.29\.83\.20:5061>', packet), 'missing Contact on re-INVITE'
        assert 'o=sipp 1 2 IN IP4 172.29.83.20' in packet and 'm=audio 12000 RTP/AVP 0' in packet, 'missing refresh SDP'
    time.sleep(.5)
    packets = [(t, src, dst, p) for t, src, dst, p in timed_packets(OUT / 'refresh.pcap')
               if re.search(r'(?im)^Call-ID:\s*' + re.escape(callid) + r'\s*\r?$', p)]
    def rows(first, source, destination, cseq):
        return [(t, p) for t, src, dst, p in packets if src == source and dst == destination
                and p.startswith(first) and re.search(r'(?im)^CSeq:\s*' + re.escape(cseq) + r'\s*\r?$', p)]
    events = [rows('INVITE ', KSIP, PBX, '1 INVITE'), rows('SIP/2.0 200 ', PBX, KSIP, '1 INVITE'),
              rows('ACK ', KSIP, PBX, '1 ACK'), rows('INVITE ', KSIP, PBX, '2 INVITE'),
              rows('SIP/2.0 200 ', PBX, KSIP, '2 INVITE'), rows('ACK ', KSIP, PBX, '2 ACK'),
              rows('BYE ', KSIP, PBX, '3 BYE'), rows('SIP/2.0 200 ', PBX, KSIP, '3 BYE')]
    assert all(events), f'missing captured signaling at positions {[i for i,e in enumerate(events) if not e]}'
    times = [min(t for t, _ in e) for e in events]
    assert times == sorted(times), f'incorrect signaling order: {times}'
    for event in (events[0], events[1], events[3], events[4]):
        packet = event[0][1]
        assert header(packet, 'Content-Type').lower() == 'application/sdp', 'missing SDP type'
        assert re.search(r'(?m)^m=audio \d+ RTP/AVP 0\r?$', packet), 'missing PCMU media offer or answer'
    for event in (events[1], events[4]):
        assert header(event[0][1], 'Contact'), 'missing Asterisk Contact'
    branches = []
    for event in (events[0], events[2], events[3], events[5], events[6]):
        values = {re.search(r'(?i);branch=([^;\s\r\n]+)', header(packet, 'Via')).group(1) for _, packet in event}
        assert len(values) == 1, f'expected exactly one downstream branch: {values}'
        branches.append(next(iter(values)))
    assert branches[0] != branches[2], 'initial and refresh shared a transaction branch'
    summary = {'call_id': callid, 'target': PBX, 'initial_branch': branches[0], 'refresh_branch': branches[2],
               'request_branches': dict(zip(['INVITE 1', 'ACK 1', 'INVITE 2', 'ACK 2', 'BYE 3'], branches)),
               'events': ['INVITE 1', '200 INVITE 1', 'ACK 1', 'INVITE 2', '200 INVITE 2', 'ACK 2', 'BYE 3', '200 BYE 3']}
    (OUT / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print('PASS real Asterisk re-INVITE, response/ACK, BYE and distinct one-branch capture', flush=True)

if __name__ == '__main__': main()
