"""Real Asterisk UDP dialogs reached through original TCP/mTLS KSIP flows.

Route headers come exclusively from received Record-Route. There is no direct
PBX SIP socket, replacement stream, fabricated route or fallback destination.
"""
import json
import re
import socket
import ssl
import struct
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
KSIP = {False: '172.29.104.10', True: '172.29.104.12'}
PBX = '172.29.104.11'
SOURCE = ('172.29.104.20', 5070)
RESULTS = []
CALLS = []
STREAMS = {}


def headers(packet, name):
    head = packet.split('\r\n\r\n', 1)[0]
    return [item.strip() for item in re.findall(
        rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', head)]


def header(packet, name):
    values = headers(packet, name)
    assert len(values) == 1, f'expected one {name}, got {values}'
    return values[0]


def routes(packet, name):
    result = []
    for value in headers(packet, name):
        matches = re.findall(r'<([^<>]+)>', value)
        assert matches and re.sub(r'<[^<>]+>|[\s,]', '', value) == '', value
        result.extend(matches)
    return result


def contact(packet):
    value = header(packet, 'Contact')
    match = re.fullmatch(r'<(sip:[^<>]+)>', value)
    assert match, f'unsupported Contact: {value}'
    return match[1]


def response(request):
    via = ''.join(f'Via: {value}\r\n' for value in headers(request, 'Via'))
    return ('SIP/2.0 200 OK\r\n' + via
            + ''.join(f'{name}: {header(request, name)}\r\n'
                      for name in ('From', 'To', 'Call-ID', 'CSeq'))
            + 'Content-Length: 0\r\n\r\n')


class Reader:
    def __init__(self, sock, trace):
        self.sock = sock
        self.trace = trace
        self.buffer = b''

    def receive(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if b'\r\n\r\n' in self.buffer:
                head, body = self.buffer.split(b'\r\n\r\n', 1)
                values = re.findall(rb'(?im)^(?:Content-Length|l)\s*:\s*(\d+)\s*$', head)
                assert len(values) == 1, 'missing/ambiguous Content-Length'
                length = int(values[0])
                assert length <= 49152, 'oversized SIP body'
                if len(body) >= length:
                    self.buffer = body[length:]
                    packet = (head + b'\r\n\r\n' + body[:length]).decode('ascii')
                    self.trace.append({'direction': 'received', 'at': time.monotonic(), 'sip': packet})
                    return packet
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('SIP frame deadline expired')
            self.sock.settimeout(remaining)
            part = self.sock.recv(65536)
            assert part, 'original caller stream closed before dialog completed'
            self.buffer += part
            assert len(self.buffer) <= 65536, 'oversized SIP stream buffer'


def connect(tls):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw.bind(SOURCE)
    raw.settimeout(4)
    try:
        raw.connect((KSIP[tls], 5061 if tls else 5060))
        if not tls:
            return raw
        context = ssl.create_default_context(cafile='/certs/ca.crt')
        context.load_cert_chain('/certs/client.crt', '/certs/client.key')
        return context.wrap_socket(raw, server_hostname='ksip.lab.invalid')
    except Exception:
        raw.close()
        raise


def ami_action(action):
    with socket.create_connection((PBX, 5038), timeout=3) as sock:
        sock.settimeout(3)
        buffer = b''

        def frame():
            nonlocal buffer
            while b'\r\n\r\n' not in buffer:
                part = sock.recv(16384)
                assert part, 'AMI closed before response'
                buffer += part
                assert len(buffer) <= 131072, 'oversized AMI response'
            value, buffer = buffer.split(b'\r\n\r\n', 1)
            return value.decode('utf-8', errors='replace')

        sock.sendall(b'Action: Login\r\nUsername: ksip-lab\r\n'
                     b'Secret: synthetic-stream-lab-only\r\nEvents: off\r\n\r\n')
        login = frame()
        assert 'Response: Success' in login, 'AMI synthetic login failed'
        actionid = uuid.uuid4().hex
        sock.sendall(f'Action: {action}\r\nActionID: {actionid}\r\n\r\n'.encode())
        answer = frame()
        assert header(answer, 'ActionID') == actionid, answer
        assert header(answer, 'Response') == 'Success', answer
        if action != 'CoreShowChannels':
            return answer
        channels = []
        while True:
            event = frame()
            assert header(event, 'ActionID') == actionid, event
            kind = header(event, 'Event')
            if kind == 'CoreShowChannelsComplete':
                assert int(header(event, 'ListItems')) == len(channels), event
                return channels
            assert kind == 'CoreShowChannel', event
            channels.append(event)


def no_channels(label):
    deadline = time.monotonic() + 5
    while True:
        state = ami_action('CoreShowChannels')
        if not state:
            (OUT / f'{label}-channels.json').write_text('[]\n', encoding='utf-8')
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f'orphan channels after {label}: {state}')
        time.sleep(.1)


def ready():
    deadline = time.monotonic() + 30
    while True:
        try:
            assert (OUT / 'capture.ready').exists(), 'capture is not ready'
            version = ami_action('CoreSettings')
            assert header(version, 'AsteriskVersion') == '20.22.0', version
            for tls in (False, True):
                sock = connect(tls)
                trace = []
                STREAMS[tls] = {'socket': sock, 'reader': Reader(sock, trace),
                                'flow_id': uuid.uuid4().hex}
                callid = uuid.uuid4().hex + '@ready.invalid'
                request = ('OPTIONS sip:health@localhost SIP/2.0\r\n'
                           f'Via: SIP/2.0/{"TLS" if tls else "TCP"} {SOURCE[0]}:{SOURCE[1]};'
                           f'branch=z9hG4bK-{uuid.uuid4().hex}\r\n'
                           'From: <sip:lab@localhost>;tag=ready\r\nTo: <sip:health@localhost>\r\n'
                           f'Call-ID: {callid}\r\nCSeq: 1 OPTIONS\r\n'
                           'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
                sock.sendall(request.encode())
                answer = STREAMS[tls]['reader'].receive(3)
                assert answer.startswith('SIP/2.0 200 '), answer
                assert header(answer, 'Call-ID') == callid
                (OUT / f'{"mtls" if tls else "tcp"}-readiness-messages.json').write_text(
                    json.dumps(trace, indent=2) + '\n', encoding='utf-8')
            (OUT / 'readiness.log').write_text(version + '\n', encoding='utf-8')
            no_channels('initial')
            return
        except (OSError, AssertionError):
            # Retry only pre-dialog listener readiness. Once ready, dialogs
            # reuse these exact sockets and never reconnect on failure.
            for stream in STREAMS.values():
                stream['socket'].close()
            STREAMS.clear()
            if time.monotonic() >= deadline:
                raise
            time.sleep(.2)


def media_echo(rtp, final):
    sdp = final.split('\r\n\r\n', 1)[1]
    ips = re.findall(r'(?m)^c=IN IP4 ([^\r\n ]+)', sdp)
    audio = re.search(r'(?m)^m=audio (\d+) RTP/AVP ([^\r\n]+)', sdp)
    assert ips and ips[-1] == PBX and audio, f'unexpected answer SDP: {sdp}'
    assert '0' in audio[2].split(), f'PCMU not negotiated: {sdp}'
    destination = (PBX, int(audio[1]))
    assert 10000 <= destination[1] <= 10100, destination
    # Every packet carries a unique known 160-byte PCMU payload. Validate RTP
    # extension/CSRC/padding offsets rather than assuming an always-12-byte header.
    sent = set()
    echoed = set()
    started = time.monotonic()
    rtp.settimeout(.06)
    for sequence in range(60):
        sample = bytes((sequence + index * 17) % 256 for index in range(160))
        sent.add(sample)
        rtp.sendto(struct.pack('!BBHII', 0x80, 0, sequence, sequence * 160, 0x4b534950) + sample,
                   destination)
        try:
            packet, source = rtp.recvfrom(4096)
        except TimeoutError:
            continue
        assert source[0] == PBX, source
        if len(packet) < 12 or packet[0] >> 6 != 2 or packet[1] & 127 != 0:
            continue
        start = 12 + 4 * (packet[0] & 15)
        if packet[0] & 16:
            assert len(packet) >= start + 4, 'truncated RTP extension'
            start += 4 + struct.unpack_from('!H', packet, start + 2)[0] * 4
        end = len(packet) - (packet[-1] if packet[0] & 32 else 0)
        payload = packet[start:end]
        if payload in sent:
            echoed.add(payload)
        if len(echoed) >= 3:
            return {'destination': list(destination), 'matched_pcmu_payloads': len(echoed),
                    'seconds': round(time.monotonic() - started, 3)}
    raise AssertionError(f'expected three distinct PCMU echoes; received {len(echoed)}')


def dialog(tls, backend_bye):
    label = ('mtls' if tls else 'tcp') + ('-backend-bye' if backend_bye else '-caller-bye')
    callid = uuid.uuid4().hex + '@' + label + '.invalid'
    trace = []
    ksip = KSIP[tls]
    stream = STREAMS[tls]
    evidence = {'name': label, 'call_id': callid, 'tls': tls, 'backend_bye': backend_bye,
                'ksip': ksip, 'flow_id': stream['flow_id']}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp:
            sip, reader = stream['socket'], stream['reader']
            reader.trace = trace
            assert sip.getsockname() == SOURCE, 'caller did not use exact trusted source'
            original_peer = sip.getpeername()
            rtp.bind((SOURCE[0], 0))
            rtpport = rtp.getsockname()[1]
            extension = '100' if backend_bye else '101'
            transport = 'TLS' if tls else 'TCP'
            caller_contact = f'sip:caller@{SOURCE[0]}:{SOURCE[1]};transport=tcp'
            from_value = '<sip:caller@sip.lab.invalid>;tag=' + uuid.uuid4().hex
            to_value = f'<sip:{extension}@sip.lab.invalid>'
            sdp = (f'v=0\r\no=lab 1 1 IN IP4 {SOURCE[0]}\r\ns=KSIP synthetic PCMU echo\r\n'
                   f'c=IN IP4 {SOURCE[0]}\r\nt=0 0\r\nm=audio {rtpport} RTP/AVP 0\r\n'
                   'a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')

            def send(packet):
                trace.append({'direction': 'sent', 'at': time.monotonic(), 'sip': packet})
                sip.sendall(packet.encode('ascii'))

            def request(method, uri, seq, to, learned_routes=(), body=''):
                return (f'{method} {uri} SIP/2.0\r\n'
                        f'Via: SIP/2.0/{transport} {SOURCE[0]}:{SOURCE[1]};'
                        f'branch=z9hG4bK-{uuid.uuid4().hex}\r\n'
                        f'From: {from_value}\r\nTo: {to}\r\nCall-ID: {callid}\r\n'
                        f'CSeq: {seq} {method}\r\nMax-Forwards: 70\r\n'
                        + ''.join(f'Route: <{route}>\r\n' for route in learned_routes)
                        + (f'Contact: <{caller_contact}>\r\nContent-Type: application/sdp\r\n' if body else '')
                        + f'Content-Length: {len(body.encode())}\r\n\r\n{body}')

            send(request('INVITE', f'sip:{extension}@sip.lab.invalid', 1, to_value, body=sdp))
            deadline = time.monotonic() + 10
            provisional = []
            while True:
                packet = reader.receive(max(.01, deadline - time.monotonic()))
                assert header(packet, 'Call-ID') == callid
                assert header(packet, 'CSeq') == '1 INVITE', packet
                if packet.startswith('SIP/2.0 200 '):
                    final = packet
                    break
                assert packet.startswith('SIP/2.0 1'), packet
                provisional.append(packet.split('\r\n', 1)[0])
                assert time.monotonic() < deadline, 'INVITE final deadline'
            assert any(item.startswith('SIP/2.0 180 ') for item in provisional), provisional
            learned = routes(final, 'Record-Route')
            expected_ingress = (f'sips:{ksip}:5061;transport=tcp;lr' if tls
                                else f'sip:{ksip}:5060;transport=tcp;lr')
            assert learned == [f'sip:{ksip}:5060;transport=udp;lr', expected_ingress], learned
            assert not headers(final, 'Route'), 'Route leaked to caller in final response'
            remote_target = contact(final)
            assert re.fullmatch(r'sip:(?:[^@;]+@)?' + re.escape(PBX)
                                + r':5060(?:;transport=udp)?', remote_target,
                                flags=re.IGNORECASE), remote_target
            assert header(final, 'From') == from_value
            tagged_to = header(final, 'To')
            assert ';tag=' in tagged_to
            dialog_routes = list(reversed(learned))
            send(request('ACK', remote_target, 1, tagged_to, dialog_routes))
            ack_at = time.monotonic()
            evidence.update({'record_route': learned, 'remote_target': remote_target,
                             'media': media_echo(rtp, final)})
            channels = ami_action('CoreShowChannels')
            assert len(channels) == 1, channels
            assert header(channels[0], 'ChannelStateDesc') == 'Up', channels
            assert header(channels[0], 'Application') == 'Echo', channels
            (OUT / f'{label}-active-channels.json').write_text(
                json.dumps(channels, indent=2) + '\n', encoding='utf-8')
            if backend_bye:
                packet = reader.receive(12)
                assert packet.startswith(f'BYE {caller_contact} SIP/2.0\r\n'), packet
                elapsed = time.monotonic() - ack_at
                assert elapsed >= 6, f'backend BYE did not cross six-second idle gap: {elapsed}'
                assert header(packet, 'Call-ID') == callid
                assert header(packet, 'From') == tagged_to and header(packet, 'To') == from_value
                assert re.fullmatch(r'\d+ BYE', header(packet, 'CSeq'))
                assert not headers(packet, 'Route'), 'local Route leaked to caller in backend BYE'
                assert sip.getsockname() == SOURCE and sip.getpeername() == original_peer
                send(response(packet))
                evidence['ack_to_backend_bye_seconds'] = round(elapsed, 3)
            else:
                send(request('BYE', remote_target, 2, tagged_to, dialog_routes))
                packet = reader.receive(5)
                assert packet.startswith('SIP/2.0 200 '), packet
                assert header(packet, 'Call-ID') == callid and header(packet, 'CSeq') == '2 BYE'
                assert header(packet, 'From') == from_value and header(packet, 'To') == tagged_to
                assert not headers(packet, 'Route'), 'Route leaked in BYE response'
            evidence['original_stream'] = True
        no_channels(label)
        CALLS.append(evidence)
    finally:
        (OUT / f'{label}-messages.json').write_text(json.dumps(trace, indent=2) + '\n', encoding='utf-8')
        (OUT / f'{label}-evidence.json').write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')


def captured():
    data = (OUT / 'asterisk.pcap').read_bytes()
    assert len(data) >= 24 and data[:4] == b'\xd4\xc3\xb2\xa1', 'capture unavailable'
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
        udp = 14 + (frame[14] & 15) * 4
        if len(frame) < udp + 8:
            continue
        source = (socket.inet_ntoa(frame[26:30]), struct.unpack_from('!H', frame, udp)[0])
        dest = (socket.inet_ntoa(frame[30:34]), struct.unpack_from('!H', frame, udp + 2)[0])
        yield seconds + micros / 1_000_000, source, dest, frame[udp + 8:].decode('ascii')


def signaling():
    assert len(CALLS) == 4, f'only {len(CALLS)} of four real dialogs completed'
    # Capture writes are unbuffered; this bounded interval also catches an
    # unacknowledged backend BYE retransmission after the caller's 200 response.
    time.sleep(.7)
    all_packets = list(captured())
    summaries = []
    for call in CALLS:
        ksip = call['ksip']
        rows = [(at, src, dst, packet) for at, src, dst, packet in all_packets
                if header(packet, 'Call-ID') == call['call_id']]
        downstream = [(at, packet) for at, src, dst, packet in rows
                      if src == (ksip, 5060) and dst == (PBX, 5060)]
        upstream = [(at, packet) for at, src, dst, packet in rows
                    if src == (PBX, 5060) and dst == (ksip, 5060)]
        invites = [(at, packet) for at, packet in downstream if packet.startswith('INVITE ')]
        branches = {re.search(r';branch=([^;\s]+)', headers(packet, 'Via')[0])[1]
                    for _, packet in invites}
        assert len(branches) == 1, f'{call["name"]}: independent INVITE branches {branches}'
        for _, packet in invites:
            assert routes(packet, 'Record-Route') == call['record_route'], packet
            assert not headers(packet, 'Route'), 'Route leaked into initial Asterisk INVITE'
            assert contact(packet) == f'sip:caller@{SOURCE[0]}:{SOURCE[1]};transport=tcp'
        acks = [(at, packet) for at, packet in downstream if packet.startswith('ACK ')]
        finals = [(at, packet) for at, packet in upstream
                  if packet.startswith('SIP/2.0 200 ') and header(packet, 'CSeq') == '1 INVITE']
        assert acks and finals, f'missing actual Asterisk final or ACK: {call["name"]}'
        final = finals[0][1]
        for _, packet in acks:
            assert packet.startswith(f'ACK {call["remote_target"]} SIP/2.0\r\n')
            assert not headers(packet, 'Route'), 'local Route leaked to Asterisk in ACK'
            for name in ('From', 'To', 'Call-ID'):
                assert header(packet, name) == header(final, name), (name, packet)
            assert header(packet, 'CSeq') == '1 ACK'
        assert not [at for at, _ in finals if at > acks[0][0] + .25], (
            'Asterisk retransmitted final after ACK: ACK was not matched')
        requests = upstream if call['backend_bye'] else downstream
        replies = downstream if call['backend_bye'] else upstream
        byes = [(at, packet) for at, packet in requests if packet.startswith('BYE ')]
        assert len(byes) == 1, f'expected one Asterisk dialog BYE without retransmission: {byes}'
        bye_at, bye = byes[0]
        assert bye_at > acks[0][0], 'BYE preceded matched ACK'
        if call['backend_bye']:
            assert bye_at - acks[0][0] >= 6, 'backend did not remain idle for six seconds'
            assert routes(bye, 'Route') == call['record_route'], 'PBX did not use received route set'
        else:
            assert not headers(bye, 'Route'), 'local Route leaked to Asterisk in caller BYE'
        responses = [(at, packet) for at, packet in replies
                     if packet.startswith('SIP/2.0 200 ') and header(packet, 'CSeq') == header(bye, 'CSeq')]
        assert len(responses) == 1 and responses[0][0] > bye_at, 'missing matched BYE 200'
        assert not headers(responses[0][1], 'Route'), 'Route leaked in captured BYE response'
        for name in ('From', 'To', 'Call-ID'):
            assert header(responses[0][1], name) == header(bye, name), name
        summaries.append({'name': call['name'], 'call_id': call['call_id'],
                          'logical_invite_branches': len(branches), 'matched_ack': True,
                          'bye_200': True, 'no_local_route_leak': True})
    (OUT / 'upstream-summary.json').write_text(json.dumps(summaries, indent=2) + '\n', encoding='utf-8')


def check(name, operation):
    started = time.monotonic()
    error = None
    try:
        operation()
        print(f'PASS {name}', flush=True)
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    RESULTS.append({'name': name, 'seconds': round(time.monotonic() - started, 3), 'error': error})
    return error is None


if check('real-asterisk-and-stream-readiness', ready):
    for tls in (False, True):
        for backend_bye in (True, False):
            name = ('mtls' if tls else 'tcp') + ('-backend-bye' if backend_bye else '-caller-bye')
            if not check(name, lambda tls=tls, backend_bye=backend_bye: dialog(tls, backend_bye)):
                # A broken dialog must not contaminate subsequent acceptance.
                break
        if any(item['error'] for item in RESULTS):
            break
    check('captured-asterisk-dialog-signaling', signaling)
    check('no-orphan-asterisk-channels', lambda: no_channels('final'))
for stream in STREAMS.values():
    stream['socket'].close()
failures = sum(bool(item['error']) for item in RESULTS)
(OUT / 'results.json').write_text(json.dumps(RESULTS, indent=2) + '\n', encoding='utf-8')
suite = ET.Element('testsuite', name='ksip-stream-asterisk', tests=str(len(RESULTS)), failures=str(failures))
for item in RESULTS:
    case = ET.SubElement(suite, 'testcase', name=item['name'], time=str(item['seconds']))
    if item['error']:
        ET.SubElement(case, 'failure', message='real dialog assertion failed').text = item['error']
ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
print(f'RESULT tests={len(RESULTS)} failures={failures}', flush=True)
raise SystemExit(bool(failures))
