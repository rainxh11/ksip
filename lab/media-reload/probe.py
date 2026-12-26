"""Real Asterisk/RTPengine call pinned across signed routing-policy reloads."""
import errno
import importlib.util
import json
import re
import secrets
import select
import socket
import struct
import time
import xml.etree.ElementTree as ET
from pathlib import Path

spec = importlib.util.spec_from_file_location('ksip_base_media_probe', '/base-media/probe.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
OUT = base.OUT
KSIP, SOURCE, RELAY, PBX = base.KSIP, base.SOURCE, base.RELAY, base.PBX
CALLS = {}
ECHOES = []
MARKERS = {}
TRACE = []
ACTIVE = None


def save(name, value):
    target = OUT / f'{name}.json'
    temporary = target.with_suffix('.next')
    temporary.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
    temporary.replace(target)


def tag(value):
    match = re.search(r'(?i)(?:^|;)\s*tag=([^;\s]+)', value)
    assert match, 'dialog tag missing'
    return match.group(1)


def request(method, call_id, branch, from_value, to='<sip:100@sip.lab.invalid>', uri='sip:100@sip.lab.invalid', cseq=1, routes='', body=''):
    content_type = 'Content-Type: application/sdp\r\n' if body else ''
    return (f'{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: {from_value}\r\nTo: {to}\r\nCall-ID: {call_id}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n{routes}Max-Forwards: 70\r\n'
            f'{content_type}Content-Length: {len(body.encode())}\r\n\r\n{body}').encode()


def sdp():
    return (f'v=0\r\no=reload 1 1 IN IP4 {SOURCE[0]}\r\ns=KSIP signed reload\r\nc=IN IP4 {SOURCE[0]}\r\n'
            't=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')


def record_response(packet):
    TRACE.append(packet)
    assert len(TRACE) <= 256, 'SIP trace bound exceeded'
    (OUT / 'sip-responses.log').write_text('\n---\n'.join(TRACE), encoding='utf-8')


def response(sock, call_id, status, method, cseq=1, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], min(.1, max(0, deadline - time.monotonic())))[0]:
            continue
        data, sender = sock.recvfrom(16385)
        assert sender == KSIP and len(data) <= 16384, 'SIP response bypassed KSIP or exceeded bound'
        packet = data.decode('ascii')
        record_response(packet)
        if base.header(packet, 'Call-ID') != call_id or base.header(packet, 'CSeq') != f'{cseq} {method}':
            continue
        if packet.startswith(f'SIP/2.0 {status} '):
            return packet
        if re.match(r'SIP/2.0 [23456]', packet):
            raise AssertionError(f'expected {status} {method}, received {packet.splitlines()[0]}')
    raise AssertionError(f'bounded response deadline for {status} {method}')


class Call:
    def __init__(self, name, generation):
        self.name = name
        self.call_id = f'media-reload-{name}-{secrets.token_hex(8)}@lab.invalid'
        self.branch = 'z9hG4bK-reload-' + secrets.token_hex(12)
        self.from_value = '<sip:caller@sip.lab.invalid>;tag=reload-' + secrets.token_hex(8)
        self.invite = request('INVITE', self.call_id, self.branch, self.from_value, body=sdp())
        self.sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sip.bind(SOURCE)
        self.rtp.bind((SOURCE[0], 12000))
        self.sequence = 0
        self.started = time.monotonic()
        self.details = {'call_id': self.call_id, 'generation': generation, 'relay_call_id': self.call_id,
                        'branch': self.branch, 'from': self.from_value, 'started_at_unix': time.time(), 'replays': []}
        CALLS[name] = self.details

    def close(self):
        self.sip.close()
        self.rtp.close()

    def begin(self):
        self.sip.sendto(self.invite, KSIP)
        self.final = response(self.sip, self.call_id, 200, 'INVITE')
        contact = re.search(r'<(sip:[^>]+)>', base.header(self.final, 'Contact'))
        assert contact, 'missing Asterisk Contact'
        self.uri = contact.group(1)
        self.to_value = base.header(self.final, 'To')
        assert base.header(self.final, 'From') == self.from_value, 'response changed caller identity'
        self.routes = ''.join(f'Route: {value.strip()}\r\n' for value in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', self.final)))
        assert self.routes, 'missing proxy Record-Route'
        body = self.final.split('\r\n\r\n', 1)[1]
        assert int(base.header(self.final, 'Content-Length')) == len(body.encode()), 'answer Content-Length mismatch'
        address = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', body)
        audio = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)', body)
        assert address and audio, 'missing PCMU answer endpoint'
        self.endpoint = (address.group(1), int(audio.group(1)))
        assert self.endpoint[0] == RELAY[0] and 30000 <= self.endpoint[1] <= 30100, 'answer bypassed bounded relay endpoint'
        self.ack = request('ACK', self.call_id, 'z9hG4bK-reload-ack-' + secrets.token_hex(8), self.from_value,
                           to=self.to_value, uri=self.uri, routes=self.routes)
        self.sip.sendto(self.ack, KSIP)
        query = base.ng('query', **{'call-id': self.call_id})
        assert query.get('result') == 'ok' and query.get('tags'), 'confirmed relay session missing'
        self.relay_tags = set(query['tags'])
        self.details.update({'to': self.to_value, 'from_tag': tag(self.from_value), 'to_tag': tag(self.to_value),
                             'contact': self.uri, 'routes': self.routes, 'relay_endpoint': self.endpoint,
                             'relay_tags': sorted(self.relay_tags), 'confirmed': True})
        save('calls', CALLS)

    def live(self):
        query = base.ng('query', **{'call-id': self.call_id})
        assert query.get('result') == 'ok', 'routing reload deleted established relay session'
        assert set(query.get('tags', {})) == self.relay_tags, 'routing reload changed relay dialog ownership'

    def send_frame(self, payload):
        sequence = self.sequence
        self.sequence += 1
        frame = struct.pack('!BBHII', 0x80, 0, sequence & 65535, (sequence * 160) & 0xffffffff, 0x12345678) + payload
        self.rtp.sendto(frame, self.endpoint)

    def echoed(self, payload, timeout):
        if not select.select([self.rtp], [], [], timeout)[0]:
            return False
        data, sender = self.rtp.recvfrom(2048)
        return (sender == self.endpoint and len(data) >= 172 and data[0] >> 6 == 2
                and data[1] & 0x7f == 0 and data[12:172] == payload)

    def echo(self, phase):
        payload = secrets.token_bytes(160)
        assert all(item['payload_hex'] != payload.hex() for item in ECHOES), 'media phases must use distinct payloads'
        proof = {'call_id': self.call_id, 'phase': phase, 'payload_hex': payload.hex(), 'sent': 0,
                 'received': 0, 'relay_endpoint': self.endpoint, 'started_at_unix': time.time(), 'required': True}
        ECHOES.append(proof)
        deadline = time.monotonic() + 6
        for _ in range(40):
            if time.monotonic() >= deadline:
                break
            self.send_frame(payload)
            proof['sent'] += 1
            if self.echoed(payload, min(.15, max(0, deadline - time.monotonic()))):
                proof['received'] += 1
                proof['finished_at_unix'] = time.time()
                save('echoes', ECHOES)
                return proof
        save('echoes', ECHOES)
        raise AssertionError(f'{phase}: no fresh PCMU echo on the original relay port')

    def replay(self, phase):
        # Drain old 2xx responses before asking the pinned transaction to replay.
        for _ in range(64):
            if not select.select([self.sip], [], [], 0)[0]:
                break
            data, sender = self.sip.recvfrom(16385)
            assert sender == KSIP and len(data) <= 16384
            record_response(data.decode('ascii'))
        else:
            raise AssertionError('SIP drain bound exceeded before replay')
        elapsed = time.monotonic() - self.started
        assert elapsed < 32, 'transaction replay missed the retention window'
        self.sip.sendto(self.invite, KSIP)
        repeated = response(self.sip, self.call_id, 200, 'INVITE')
        assert base.header(repeated, 'From') == self.from_value and base.header(repeated, 'To') == self.to_value, 'reload changed replayed dialog identity'
        assert repeated.split('\r\n\r\n', 1)[1] == self.final.split('\r\n\r\n', 1)[1], 'reload changed replayed SDP or relay port'
        self.sip.sendto(self.ack, KSIP)
        self.details['replays'].append({'phase': phase, 'seconds_since_initial': round(elapsed, 6)})
        self.live()
        save('calls', CALLS)

    def end(self):
        wire = request('BYE', self.call_id, 'z9hG4bK-reload-bye-' + secrets.token_hex(8), self.from_value,
                       to=self.to_value, uri=self.uri, cseq=2, routes=self.routes)
        self.sip.sendto(wire, KSIP)
        response(self.sip, self.call_id, 200, 'BYE', 2)
        base.wait_removed(self.call_id)
        result = base.ng('query', **{'call-id': self.call_id})
        assert result.get('result') == 'error' and result.get('error-reason') == 'Unknown call-id', 'relay still owns ended dialog'
        self.details.update({'removed': True, 'ended_at_unix': time.time(), 'ended_at_monotonic': time.monotonic()})
        save('calls', CALLS)


def load_marker(name):
    path = OUT / f'{name}.json'
    data = path.read_bytes()
    assert len(data) <= 16384, 'phase marker exceeded bound'
    value = json.loads(data)
    assert isinstance(value, dict), 'invalid phase marker'
    return value


def wait_marker(name, generation, event, timeout=35):
    deadline = time.monotonic() + timeout
    hold = secrets.token_bytes(160)
    next_frame = 0
    while time.monotonic() < deadline:
        now = time.monotonic()
        if ACTIVE is not None and now >= next_frame:
            ACTIVE.send_frame(hold)
            next_frame = now + .1
        if ACTIVE is not None:
            ACTIVE.echoed(hold, 0)
        try:
            value = load_marker(name)
        except FileNotFoundError:
            time.sleep(.02)
            continue
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
            time.sleep(.02)
            continue
        assert value.get('generation') == generation, f'{name}: unexpected active generation'
        assert re.fullmatch(r'[0-9a-f]{64}', value.get('manifest_sha256', '')), f'{name}: missing manifest digest'
        assert event in value.get('audit_event', ''), f'{name}: missing real server audit evidence'
        MARKERS[name] = value
        save('observed-phases', MARKERS)
        return value
    raise AssertionError(f'bounded signed-reload marker deadline: {name}')


def denied(name):
    call_id = f'media-reload-{name}-{secrets.token_hex(8)}@lab.invalid'
    branch = 'z9hG4bK-reload-denied-' + secrets.token_hex(8)
    from_value = '<sip:caller@sip.lab.invalid>;tag=deny-' + secrets.token_hex(8)
    wire = request('INVITE', call_id, branch, from_value, body=sdp())
    ACTIVE.sip.sendto(wire, KSIP)
    final = response(ACTIVE.sip, call_id, 403, 'INVITE')
    ACTIVE.sip.sendto(request('ACK', call_id, branch, from_value, to=base.header(final, 'To')), KSIP)
    result = base.ng('query', **{'call-id': call_id})
    assert result.get('result') == 'error' and result.get('error-reason') == 'Unknown call-id', 'denied fresh call allocated relay state'
    CALLS[name] = {'call_id': call_id, 'branch': branch, 'final': 403, 'removed': True, 'generation': 2}
    save('calls', CALLS)


def readiness():
    base.captures_ready()
    base.health()
    initial = load_marker('initial-generation')
    assert initial.get('generation') == 1, 'initial policy generation is not 1'
    MARKERS['initial-generation'] = initial


def establish():
    global ACTIVE
    ACTIVE = Call('active', 1)
    ACTIVE.begin()
    proof = ACTIVE.echo('before-reload')
    save('active-call', {**ACTIVE.details, 'current_generation': 1, 'generation_source': 'initial-generation.json',
                         'first_echo_payload_hex': proof['payload_hex'], 'first_echo_sent': proof['sent'],
                         'first_echo_received': proof['received'], 'active_at_unix': time.time()})


def denial_phase():
    wait_marker('denial-applied', 2, 'Routing generation activated')
    ACTIVE.replay('denial-applied')
    ACTIVE.echo('after-denial-reload')
    denied('denied-v2')
    ACTIVE.live()
    ACTIVE.echo('after-fresh-denial')
    save('denial-checked', {'generation': 2, 'call_id': ACTIVE.call_id, 'denied_call_id': CALLS['denied-v2']['call_id']})


def rejection_phase():
    wait_marker('rejection-applied', 2, 'Routing generation rejected')
    ACTIVE.replay('rejection-applied')
    ACTIVE.echo('after-rejected-candidate')
    denied('denied-rejected-candidate')
    ACTIVE.live()
    ACTIVE.echo('after-rejected-candidate-denial')
    save('rejection-checked', {'generation': 2, 'call_id': ACTIVE.call_id,
                             'denied_call_id': CALLS['denied-rejected-candidate']['call_id']})


def rollback_phase():
    wait_marker('rollback-applied', 3, 'Routing generation activated')
    ACTIVE.replay('rollback-applied')
    ACTIVE.echo('after-rollback')
    wait_marker('retirement-2-applied', 3, 'Routing generation retired', timeout=80)
    elapsed = time.monotonic() - ACTIVE.started
    assert elapsed > 32, 'older dialog was not exercised beyond INVITE retention'
    ACTIVE.details['seconds_before_final_echo'] = round(elapsed, 6)
    ACTIVE.live()
    ACTIVE.echo('after-denial-generation-retired')
    ACTIVE.end()
    save('old-call-ended', {'call_id': ACTIVE.call_id, 'ended_at_unix': ACTIVE.details['ended_at_unix'],
                           'ended_at_monotonic': ACTIVE.details['ended_at_monotonic'], 'relay_removed': True})
    ACTIVE.close()


def after_rollback():
    call = Call('rollback', 3)
    try:
        call.begin()
        call.echo('new-call-after-rollback')
        call.end()
    finally:
        call.close()


def capture_assertions():
    assert set(CALLS) == {'active', 'denied-v2', 'denied-rejected-candidate', 'rollback'}, 'incomplete signed media reload scenarios'
    assert all(call.get('removed') for call in CALLS.values()), 'call cleanup did not complete'
    relay_packets = list(base.packets(OUT / 'relay.pcap'))
    sip_packets = list(base.packets(OUT / 'asterisk.pcap'))
    operations = []
    replies = {}
    for src, dst, sport, dport, data, stamp in relay_packets:
        if (src, dst, dport) != (KSIP[0], RELAY[0], RELAY[1]) and (src, dst, sport) != (RELAY[0], KSIP[0], RELAY[1]):
            continue
        cookie, body = data.split(b' ', 1)
        value = json.loads(body)
        if src == KSIP[0]:
            assert value.get('command') in ('offer', 'answer', 'delete', 'query'), 'unexpected native NG command'
            operations.append((cookie, value, stamp))
        else:
            replies[cookie] = value
    assert len({cookie for cookie, _, _ in operations}) == len(operations), 'native NG operation cookie was reused'
    downstream = []
    upstream = []
    for src, dst, _, dport, packet, stamp in sip_packets:
        if (src, dst) not in ((KSIP[0], PBX), (PBX, KSIP[0])):
            continue
        text = packet.decode('ascii')
        if src == KSIP[0] and dport == 5060:
            downstream.append((text, stamp))
        elif src == PBX:
            upstream.append((text, stamp))
    successful_ids = {CALLS[name]['call_id'] for name in ('active', 'rollback')}
    actual_ids = {base.header(text, 'Call-ID') for text, _ in downstream if text.startswith('INVITE ')}
    assert actual_ids == successful_ids, 'denied or unexpected INVITE reached real Asterisk'
    summary = {}
    logical_branches = {}
    legs = [(SOURCE[0], RELAY[0]), (RELAY[0], PBX), (PBX, RELAY[0]), (RELAY[0], SOURCE[0])]
    for name, call in CALLS.items():
        call_id = call['call_id']
        ng_work = [(cookie, value, stamp) for cookie, value, stamp in operations if value.get('call-id') == call_id]
        sip_work = [(text, stamp) for text, stamp in downstream if base.header(text, 'Call-ID') == call_id]
        if name.startswith('denied'):
            assert not ng_work, f'{name}: denied request issued native relay work'
            assert not sip_work, f'{name}: denied INVITE or ACK reached Asterisk'
            summary[name] = {'call_id': call_id, 'final': 403, 'ng_operations': [], 'downstream_requests': 0}
            continue
        names = [value['command'] for _, value, _ in ng_work]
        assert names == ['offer', 'answer', 'delete'], f'{name}: replay/reload changed NG lifecycle: {names}'
        assert all(replies.get(cookie, {}).get('result') == 'ok' for cookie, _, _ in ng_work), f'{name}: missing real NG success reply'
        invites = [text for text, _ in sip_work if text.startswith('INVITE ')]
        assert invites, f'{name}: missing real Asterisk INVITE'
        branches = {re.search(r'(?i)\bbranch=([^;\s,]+)', base.header(text, 'Via')).group(1) for text in invites}
        assert len(branches) == 1, f'{name}: more than one logical SIP INVITE branch'
        logical_branches[name] = next(iter(branches))
        for text in invites:
            assert base.header(text, 'CSeq') == '1 INVITE', f'{name}: unexpected downstream re-INVITE'
            body = text.split('\r\n\r\n', 1)[1]
            assert int(base.header(text, 'Content-Length')) == len(body.encode()), 'downstream SDP length mismatch'
            assert re.search(r'(?m)^c=IN IP4 172\.29\.92\.12\r?$', body), 'downstream SDP bypassed relay'
            audio = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)', body)
            assert audio and 30000 <= int(audio.group(1)) <= 30100, 'downstream relay SDP port invalid'
        assert any(text.startswith('ACK ') and base.header(text, 'CSeq') == '1 ACK' for text, _ in sip_work), f'{name}: missing Asterisk ACK'
        assert any(text.startswith('BYE ') and base.header(text, 'CSeq') == '2 BYE' for text, _ in sip_work), f'{name}: missing Asterisk BYE'
        assert any(text.startswith('SIP/2.0 200 ') and base.header(text, 'Call-ID') == call_id and base.header(text, 'CSeq') == '2 BYE'
                   for text, _ in upstream), f'{name}: missing captured Asterisk BYE/200'
        required = [proof for proof in ECHOES if proof['call_id'] == call_id and proof['required']]
        expected_phases = (['before-reload', 'after-denial-reload', 'after-fresh-denial', 'after-rejected-candidate',
                            'after-rejected-candidate-denial', 'after-rollback', 'after-denial-generation-retired']
                           if name == 'active' else ['new-call-after-rollback'])
        assert [proof['phase'] for proof in required] == expected_phases, f'{name}: missing fresh media phase'
        original_ports = {}
        for proof in required:
            payload = bytes.fromhex(proof['payload_hex'])
            media = [(src, dst, sport, dport) for src, dst, sport, dport, data, _ in relay_packets
                     if len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 0x7f == 0 and data[12:172] == payload]
            for src, dst in legs:
                ports = {(sport, dport) for source, destination, sport, dport in media
                         if source == src and destination == dst and (30000 <= sport <= 30100 or 30000 <= dport <= 30100)}
                assert ports, f'{name}/{proof["phase"]}: missing captured RTP leg {src}->{dst}'
                if not original_ports.get((src, dst)):
                    original_ports[(src, dst)] = ports
                else:
                    assert ports == original_ports[(src, dst)], f'{name}/{proof["phase"]}: reload changed media ports on {src}->{dst}'
            port = call['relay_endpoint'][1]
            assert any(src == SOURCE[0] and dst == RELAY[0] and dport == port for src, dst, _, dport in media), 'PCMU did not use original negotiated answer port'
            assert any(src == RELAY[0] and dst == SOURCE[0] and sport == port for src, dst, sport, _ in media), 'PCMU echo did not use original negotiated answer port'
        assert ng_work[-1][2] >= max(proof['finished_at_unix'] for proof in required), 'relay session was deleted before final proved media phase'
        summary[name] = {'call_id': call_id, 'generation': call['generation'], 'ng_operations': names,
                         'invite_packets': len(invites), 'logical_branches': sorted(branches),
                         'relay_endpoint': call['relay_endpoint'], 'media_phases': expected_phases,
                         'rtp_ports': [{'source': src, 'destination': dst, 'ports': sorted(ports)}
                                       for (src, dst), ports in original_ports.items()]}
    assert logical_branches['active'] != logical_branches['rollback'], 'new call after rollback reused the original logical branch'
    assert len(operations) == 6, 'unexpected or orphan native relay operation outside the two successful calls'
    save('capture-summary', {'calls': summary, 'rtp_legs': legs, 'observed_generations': [1, 2, 2, 3]})


def captures():
    deadline = time.monotonic() + 5
    while True:
        try:
            capture_assertions()
            return
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
        except OSError as exc:
            if exc.errno != errno.ENODATA or time.monotonic() >= deadline:
                raise
        time.sleep(.1)


def no_leaks():
    assert len(CALLS) == 4 and all(call.get('removed') for call in CALLS.values()), 'required media/denial cleanup did not finish'
    for call in CALLS.values():
        result = base.ng('query', **{'call-id': call['call_id']})
        assert result.get('result') == 'error' and result.get('error-reason') == 'Unknown call-id', 'relay state survived reload/teardown'


def main():
    steps = [('readiness', readiness), ('active-call-before-reload', establish),
             ('signed-denial-preserves-active-call', denial_phase),
             ('rejected-candidate-preserves-denial-and-call', rejection_phase),
             ('rollback-and-original-teardown', rollback_phase), ('new-call-after-rollback', after_rollback)]
    try:
        for name, fn in steps:
            if not base.case(name, fn):
                save('probe-failed', {'phase': name, 'failed_at_unix': time.time()})
                break
        base.case('independent-media-reload-captures', captures)
        base.case('no-relay-leaks', no_leaks)
    finally:
        if ACTIVE is not None:
            ACTIVE.close()
    failures = sum(item['error'] is not None for item in base.RESULTS)
    save('results', base.RESULTS)
    save('calls', CALLS)
    save('echoes', ECHOES)
    suite = ET.Element('testsuite', name='ksip-media-reload', tests=str(len(base.RESULTS)), failures=str(failures))
    for item in base.RESULTS:
        node = ET.SubElement(suite, 'testcase', name=item['name'], time=str(item['seconds']))
        if item['error']:
            ET.SubElement(node, 'failure', message='assertion failed').text = item['error']
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    print(f'RESULT tests={len(base.RESULTS)} failures={failures}', flush=True)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
