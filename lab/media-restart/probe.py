"""Persistent plain-media quarantine after a KSIP-only crash, with real NG/RTP."""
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

spec = importlib.util.spec_from_file_location('base_media_fault', '/base-fault/probe.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
OUT = Path('/artifacts')
KSIP = ('172.29.106.10', 5060)
SOURCE = ('172.29.106.20', 5061)
RELAY = ('172.29.106.13', 2223)
PEER = ('172.29.106.11', 9000)
URI = 'sip:100@sip.lab.invalid'
CALLS = {}
ECHOES = []
ATTEMPTS = {}
WINDOWS = {}
TRACE = []
CLEANUP = {}
ORIGINAL = None
SIP = None
NEW_TAG = 'replacement-' + secrets.token_hex(8)


def save(name, value):
    path = OUT / f'{name}.json'
    temporary = path.with_suffix('.next')
    temporary.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)


def field(text, name):
    return base.field(text, name)


def tag(value):
    match = re.search(r'(?i)(?:^|;)\s*tag=([^;\s]+)', value)
    assert match, 'SIP dialog tag missing'
    return match.group(1)


def request(method, call_id, from_tag, branch, cseq=1, to='<sip:100@sip.lab.invalid>', uri=URI, routes='', body=''):
    content_type = 'Content-Type: application/sdp\r\n' if body else ''
    return (f'{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag={from_tag}\r\nTo: {to}\r\nCall-ID: {call_id}\r\n'
            f'CSeq: {cseq} {method}\r\nContact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{routes}Max-Forwards: 70\r\n{content_type}Content-Length: {len(body.encode())}\r\n\r\n{body}').encode()


def sdp(port, version=1):
    return (f'v=0\r\no=restart 1 {version} IN IP4 {SOURCE[0]}\r\ns=KSIP persistent media\r\nc=IN IP4 {SOURCE[0]}\r\n'
            f't=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')


def receive(call_id, status, method, cseq=1, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not select.select([SIP], [], [], min(.1, max(0, deadline - time.monotonic())))[0]:
            continue
        data, sender = SIP.recvfrom(16385)
        assert sender == KSIP and len(data) <= 16384, 'SIP response bypassed host or exceeded bound'
        packet = data.decode('ascii')
        TRACE.append(packet)
        assert len(TRACE) <= 256, 'SIP response history bound exceeded'
        (OUT / 'sip-responses.log').write_text('\n---\n'.join(TRACE), encoding='utf-8')
        if field(packet, 'Call-ID') != call_id or field(packet, 'CSeq') != f'{cseq} {method}':
            continue
        if packet.startswith(f'SIP/2.0 {status} '):
            return packet
        if re.match(r'SIP/2.0 [23456]', packet):
            raise AssertionError(f'expected {status} {method}; received {packet.splitlines()[0]}')
    raise AssertionError(f'bounded SIP deadline for {status} {method}')


def ng(command, call_id=None, cookie=None, **fields):
    cookie = cookie or ('probe-' + secrets.token_hex(12)).encode()
    payload = {'command': command, **fields}
    if call_id is not None:
        payload['call-id'] = call_id
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(RELAY)
        sock.sendall(cookie + b' ' + json.dumps(payload).encode())
        packet = sock.recv(16385)
    prefix, body = packet.split(b' ', 1)
    assert prefix == cookie and len(packet) <= 16384, 'invalid direct relay reply'
    return json.loads(body)


def absent(call_id):
    return ng('query', call_id) == {'result': 'error', 'error-reason': 'Unknown call-id'}


def wait_removed(call_id):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if absent(call_id):
            return
        time.sleep(.1)
    raise AssertionError('real relay session remained after teardown/expiry')


def health(timeout=2):
    call_id = 'restart-health-' + secrets.token_hex(8) + '@lab.invalid'
    branch = 'z9hG4bK-health-' + secrets.token_hex(8)
    SIP.sendto(request('OPTIONS', call_id, 'health', branch, uri='sip:health@localhost'), KSIP)
    receive(call_id, 200, 'OPTIONS', timeout=timeout)


class Call:
    def __init__(self, name, port, call_id=None, from_tag=None, cseq=1):
        self.name = name
        self.call_id = call_id or f'media-restart-{name}-{secrets.token_hex(8)}@lab.invalid'
        self.from_tag = from_tag or 'caller-' + secrets.token_hex(8)
        self.branch = 'z9hG4bK-restart-' + secrets.token_hex(12)
        self.cseq = cseq
        self.port = port
        self.invite = request('INVITE', self.call_id, self.from_tag, self.branch, cseq, body=sdp(port, cseq))
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp.bind((SOURCE[0], port))
        self.sequence = 0
        self.details = {'call_id': self.call_id, 'from_tag': self.from_tag, 'branch': self.branch,
                        'invite_cseq': cseq, 'client_rtp_port': port, 'started_at_unix': time.time()}
        CALLS[name] = self.details

    def begin(self):
        SIP.sendto(self.invite, KSIP)
        final = receive(self.call_id, 200, 'INVITE', self.cseq)
        assert tag(field(final, 'From')) == self.from_tag, 'response changed caller tag'
        self.to = field(final, 'To')
        self.to_tag = tag(self.to)
        contact = re.search(r'<(sip:[^>]+)>', field(final, 'Contact'))
        assert contact, 'missing real peer remote target'
        self.uri = contact.group(1)
        self.routes = ''.join(f'Route: {value.strip()}\r\n' for value in reversed(re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)))
        assert self.routes, 'missing host route set'
        body = final.split('\r\n\r\n', 1)[1]
        assert int(field(final, 'Content-Length')) == len(body.encode()), 'answer length mismatch'
        address = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', body)
        port = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)', body)
        assert address and port, 'missing answer media endpoint'
        self.endpoint = (address.group(1), int(port.group(1)))
        assert self.endpoint[0] == RELAY[0] and 30000 <= self.endpoint[1] <= 30100, 'answer bypassed real bounded relay'
        SIP.sendto(request('ACK', self.call_id, self.from_tag, 'z9hG4bK-ack-' + secrets.token_hex(8), self.cseq,
                           to=self.to, uri=self.uri, routes=self.routes), KSIP)
        self.live()
        self.details.update({'to_tag': self.to_tag, 'relay_endpoint': self.endpoint, 'confirmed': True})
        save('calls', CALLS)

    def live(self):
        result = ng('query', self.call_id)
        assert result.get('result') == 'ok' and self.from_tag in result.get('tags', {}) and self.to_tag in result['tags'], 'original relay ownership vanished or changed'

    def frame(self, payload):
        sequence = self.sequence
        self.sequence += 1
        packet = struct.pack('!BBHII', 0x80, 0, sequence & 65535, (sequence * 160) & 0xffffffff, 0x12345678) + payload
        self.rtp.sendto(packet, self.endpoint)

    def received(self, payload, timeout):
        if not select.select([self.rtp], [], [], timeout)[0]:
            return False
        data, sender = self.rtp.recvfrom(2048)
        return (sender == self.endpoint and len(data) >= 172 and data[0] >> 6 == 2
                and data[1] & 0x7f == 0 and data[12:172] == payload)

    def echo(self, phase):
        payload = secrets.token_bytes(160)
        assert all(item['payload_hex'] != payload.hex() for item in ECHOES), 'media proof payload reused'
        proof = {'name': self.name, 'call_id': self.call_id, 'from_tag': self.from_tag, 'phase': phase,
                 'payload_hex': payload.hex(), 'sent': 0, 'received': 0, 'started_at_unix': time.time()}
        ECHOES.append(proof)
        deadline = time.monotonic() + 6
        for _ in range(40):
            if time.monotonic() >= deadline:
                break
            self.frame(payload)
            proof['sent'] += 1
            if self.received(payload, min(.15, max(0, deadline - time.monotonic()))):
                proof['received'] += 1
                proof['finished_at_unix'] = time.time()
                save('echoes', ECHOES)
                return proof
        save('echoes', ECHOES)
        raise AssertionError(f'{phase}: fresh PCMU echo missing from negotiated relay endpoint')

    def end(self):
        SIP.sendto(request('BYE', self.call_id, self.from_tag, 'z9hG4bK-bye-' + secrets.token_hex(8), self.cseq + 1,
                           to=self.to, uri=self.uri, routes=self.routes), KSIP)
        receive(self.call_id, 200, 'BYE', self.cseq + 1)
        wait_removed(self.call_id)
        self.details.update({'removed': True, 'ended_at_unix': time.time()})
        save('calls', CALLS)

    def close(self):
        self.rtp.close()


def native_operations():
    requests, replies = base.exchanges(list(base.packets('relay')), KSIP[0], RELAY[0], RELAY[1], ('offer', 'answer', 'delete', 'query'))
    return requests, replies


def poll_capture(check, stable=0, timeout=5):
    deadline = time.monotonic() + timeout
    positive_at = None
    while True:
        try:
            check()
            positive_at = positive_at or time.monotonic()
            if time.monotonic() - positive_at >= stable:
                return
        except AssertionError:
            positive_at = None
            if time.monotonic() >= deadline:
                raise
        except OSError as exc:
            if exc.errno != errno.ENODATA or time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            raise AssertionError('capture observation deadline exceeded')
        time.sleep(.1)


def expect_native(expected):
    def check():
        requests, _ = native_operations()
        actual = [(value.get('call-id'), value['command']) for _, value, _ in requests]
        assert actual == expected, f'native NG sequence changed: {actual}'
    return check


def readiness():
    deadline = time.monotonic() + 25
    last = None
    while time.monotonic() < deadline:
        try:
            assert all((OUT / f'{name}.pcap').exists() and (OUT / f'{name}.pcap').stat().st_size >= 24 for name in ('relay', 'peer')), 'capture not ready'
            assert ng('ping').get('result') == 'pong', 'real relay not ready'
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                control.settimeout(.5)
                control.sendto(b'{"action":"status"}', PEER)
                data, sender = control.recvfrom(16385)
                assert sender == PEER and json.loads(data).get('ok'), 'synthetic peer not ready'
            health(.5)
            return
        except (OSError, AssertionError) as exc:
            last = exc
            time.sleep(.1)
    raise AssertionError(f'readiness deadline: {last}')


def establish():
    global ORIGINAL
    ORIGINAL = Call('original', 12000)
    ORIGINAL.begin()
    proof = ORIGINAL.echo('before-crash')
    def initial_capture():
        expect_native([(ORIGINAL.call_id, 'offer'), (ORIGINAL.call_id, 'answer')])()
        assert any(src == KSIP[0] and dst == PEER[0] and data.startswith(b'ACK ')
                   and field(data.decode('ascii'), 'Call-ID') == ORIGINAL.call_id
                   for src, dst, _, _, data, _ in base.packets('peer')), 'independent capture missed original ACK'
    poll_capture(initial_capture)
    WINDOWS['active_at_unix'] = time.time()
    save('active-call', {**ORIGINAL.details, 'relay_call_id': ORIGINAL.call_id, 'active_at_unix': WINDOWS['active_at_unix'],
                         'echo_payload_hex': proof['payload_hex'], 'echo_sent': proof['sent'], 'echo_received': proof['received']})


def restarted():
    deadline = time.monotonic() + 40
    pulse = secrets.token_bytes(160)
    next_frame = 0
    while time.monotonic() < deadline:
        now = time.monotonic()
        if now >= next_frame:
            ORIGINAL.frame(pulse)
            next_frame = now + .1
        ORIGINAL.received(pulse, 0)
        try:
            marker = json.loads((OUT / 'restarted.json').read_text(encoding='utf-8'))
        except FileNotFoundError:
            time.sleep(.02)
            continue
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
            time.sleep(.02)
            continue
        assert marker.get('signal') == 'SIGKILL' and marker.get('crash_exit_code') == 137, 'KSIP was not killed by the required crash signal'
        assert marker.get('old_started_at') and marker.get('new_started_at') != marker['old_started_at'], 'server did not actually restart'
        assert all(marker.get(key) for key in ('server_id', 'relay_id', 'relay_started_at', 'peer_id', 'peer_started_at', 'probe_id', 'probe_started_at')), 'missing survivor identity evidence'
        assert marker.get('journal_retained_before') == 0 and marker.get('journal_retained_after') == 1, 'durable journal did not retain the original session across crash'
        WINDOWS['restart'] = marker
        break
    else:
        raise AssertionError('KSIP-only restart marker deadline')
    health()
    ORIGINAL.live()
    ORIGINAL.echo('after-restart')
    poll_capture(expect_native([(ORIGINAL.call_id, 'offer'), (ORIGINAL.call_id, 'answer')]), stable=1)
    WINDOWS['startup_observed_until_unix'] = time.time()
    save('windows', WINDOWS)


def reject_same_tag():
    WINDOWS['same_tag_sent_at_unix'] = time.time()
    SIP.sendto(ORIGINAL.invite, KSIP)
    final = receive(ORIGINAL.call_id, 500, 'INVITE', ORIGINAL.cseq)
    SIP.sendto(request('ACK', ORIGINAL.call_id, ORIGINAL.from_tag, ORIGINAL.branch, ORIGINAL.cseq, to=field(final, 'To')), KSIP)
    poll_capture(expect_native([(ORIGINAL.call_id, 'offer'), (ORIGINAL.call_id, 'answer')]))
    ORIGINAL.live()
    ORIGINAL.echo('after-same-tag-rejection')
    ATTEMPTS['same-tag'] = {'call_id': ORIGINAL.call_id, 'from_tag': ORIGINAL.from_tag, 'branch': ORIGINAL.branch, 'cseq': 1, 'status': 500}
    save('attempts', ATTEMPTS)
    save('windows', WINDOWS)


def reject_live_replacement():
    branch = 'z9hG4bK-live-replacement-' + secrets.token_hex(12)
    WINDOWS['replacement_live_sent_at_unix'] = time.time()
    SIP.sendto(request('INVITE', ORIGINAL.call_id, NEW_TAG, branch, 2, body=sdp(12008, 2)), KSIP)
    final = receive(ORIGINAL.call_id, 500, 'INVITE', 2)
    SIP.sendto(request('ACK', ORIGINAL.call_id, NEW_TAG, branch, 2, to=field(final, 'To')), KSIP)
    poll_capture(expect_native([(ORIGINAL.call_id, 'offer'), (ORIGINAL.call_id, 'answer'), (ORIGINAL.call_id, 'query')]))
    ORIGINAL.live()
    ORIGINAL.echo('after-live-replacement-rejection')
    ATTEMPTS['live-replacement'] = {'call_id': ORIGINAL.call_id, 'from_tag': NEW_TAG, 'branch': branch, 'cseq': 2, 'status': 500}
    save('attempts', ATTEMPTS)
    save('windows', WINDOWS)


def unaffected():
    call = Call('unaffected', 12004)
    try:
        call.begin()
        call.echo('unaffected-new-call')
        call.end()
    finally:
        call.close()
    ORIGINAL.live()
    ORIGINAL.echo('after-unaffected-call')


def expire_and_reclaim():
    ORIGINAL.live()
    ORIGINAL.echo('before-test-owned-expiry')
    cookie = ('probe-expiry-' + secrets.token_hex(12)).encode()
    fields = {'from-tag': ORIGINAL.from_tag, 'to-tag': ORIGINAL.to_tag}
    CLEANUP.update({'call_id': ORIGINAL.call_id, 'cookie': cookie.decode(), 'fields': fields, 'sent_at_unix': time.time()})
    result = ng('delete', ORIGINAL.call_id, cookie, **fields)
    assert result.get('result') == 'ok', 'known original relay session did not accept test-owned expiry'
    wait_removed(ORIGINAL.call_id)
    CLEANUP['confirmed_absent_at_unix'] = time.time()
    ORIGINAL.details.update({'externally_expired': True, 'removed': True})
    ORIGINAL.close()
    save('test-owned-expiry', CLEANUP)
    replacement = Call('replacement', 12008, call_id=ORIGINAL.call_id, from_tag=NEW_TAG, cseq=3)
    assert replacement.branch != ATTEMPTS['live-replacement']['branch'], 'replacement retry reused the failed transaction branch'
    WINDOWS['replacement_absent_sent_at_unix'] = time.time()
    try:
        replacement.begin()
        replacement.echo('replacement-after-authoritative-absence')
        replacement.end()
    finally:
        replacement.close()
    save('windows', WINDOWS)


def capture_assertions():
    assert set(CALLS) == {'original', 'unaffected', 'replacement'}, 'incomplete restart scenarios'
    assert set(ATTEMPTS) == {'same-tag', 'live-replacement'}, 'missing recovered-owner rejection'
    assert all(call.get('removed') for call in CALLS.values()), 'relay cleanup did not complete'
    assert WINDOWS.get('restart') and CLEANUP.get('confirmed_absent_at_unix'), 'missing real restart or scoped expiry'
    relay_packets = list(base.packets('relay'))
    peer_packets = list(base.packets('peer'))
    native, native_replies = base.exchanges(relay_packets, KSIP[0], RELAY[0], RELAY[1], ('offer', 'answer', 'delete', 'query'))
    original_id = ORIGINAL.call_id
    unaffected_id = CALLS['unaffected']['call_id']
    expected = [(original_id, 'offer'), (original_id, 'answer'), (original_id, 'query'),
                (unaffected_id, 'offer'), (unaffected_id, 'answer'), (unaffected_id, 'delete'),
                (original_id, 'query'), (original_id, 'offer'), (original_id, 'answer'), (original_id, 'delete')]
    actual = [(value.get('call-id'), value.get('command')) for _, value, _ in native]
    assert actual == expected, f'native allocations/query/cleanup replayed or strayed: {actual}'
    assert len({cookie for cookie, _, _ in native}) == len(native), 'native NG cookie reused across restart'
    assert all(stamp <= WINDOWS['active_at_unix'] for _, _, stamp in native[:2]), 'initial native allocation crossed the crash barrier'
    assert native[2][2] >= WINDOWS['replacement_live_sent_at_unix'], 'startup or same-tag retry issued unexpected NG work'
    assert native[6][2] >= WINDOWS['replacement_absent_sent_at_unix'], 'absence query preceded the new owner admission attempt'
    queries = [native[2], native[6]]
    for cookie, value, _ in queries:
        assert cookie.startswith(b'r'), 'recovered-owner query cookie lacks recovery prefix'
        assert value == {'command': 'query', 'call-id': original_id}, 'recovery query is not strictly read-only and call-scoped'
    assert queries[1][0] == b'r' + native[7][0], 'authoritative absence query did not belong to the following offer job'
    live_reply = native_replies.get(queries[0][0], {})
    assert live_reply.get('result') == 'ok' and ORIGINAL.from_tag in live_reply.get('tags', {}) and ORIGINAL.to_tag in live_reply['tags'], 'actual relay did not report surviving original ownership'
    absence_reply = native_replies.get(queries[1][0], {})
    assert absence_reply == {'result': 'error', 'error-reason': 'Unknown call-id'}, 'new owner was not preceded by authoritative absence'
    for index, (cookie, value, _) in enumerate(native):
        if value['command'] != 'query':
            assert native_replies.get(cookie, {}).get('result') == 'ok', f'actual native mutation {index} failed'
    for index in (0, 1):
        assert native[index][1].get('from-tag') == ORIGINAL.from_tag, 'pre-crash allocation changed original media key'
    for index in (7, 8, 9):
        assert native[index][1].get('from-tag') == NEW_TAG, 'post-absence allocation reused the crashed owner key'
    for index in (3, 4, 5):
        assert native[index][1].get('from-tag') == CALLS['unaffected']['from_tag'], 'unrelated call shared a recovered owner'
    test_requests, test_replies = base.exchanges(relay_packets, SOURCE[0], RELAY[0], RELAY[1])
    assert len(test_requests) == 1, 'probe issued an allocation or more than the one authorized expiry delete'
    cleanup_cookie, cleanup_request, _ = test_requests[0]
    assert cleanup_cookie.decode() == CLEANUP['cookie'] and cleanup_cookie.startswith(b'probe-expiry-'), 'cleanup was not the explicit test-owned expiry operation'
    assert cleanup_request == {'command': 'delete', 'call-id': original_id, 'from-tag': ORIGINAL.from_tag, 'to-tag': ORIGINAL.to_tag}, 'test expiry did not target only the known original session'
    assert test_replies.get(cleanup_cookie, {}).get('result') == 'ok', 'real relay did not confirm test-owned expiry'
    cleanup_reply_times = []
    for src, dst, sport, _, data, stamp in relay_packets:
        if (src, dst, sport) == (RELAY[0], SOURCE[0], RELAY[1]) and data.split(b' ', 1)[0] == cleanup_cookie:
            cleanup_reply_times.append(stamp)
    assert len(cleanup_reply_times) == 1 and native[6][2] > cleanup_reply_times[0], 'new native absence query did not follow real test-owned expiry'
    downstream = []
    upstream = []
    for src, dst, _, dport, data, stamp in peer_packets:
        if (src, dst, dport) == (KSIP[0], PEER[0], 5060):
            downstream.append((data.decode('ascii'), stamp))
        elif src == PEER[0] and dst == KSIP[0] and data.startswith(b'SIP/2.0 '):
            upstream.append(data.decode('ascii'))
    assert {field(text, 'Call-ID') for text, _ in downstream if text.startswith('INVITE ')} == {original_id, unaffected_id}, 'stray SIP call reached independent peer'
    all_branches = set()
    summary = {}
    expected_phases = {'original': ['before-crash', 'after-restart', 'after-same-tag-rejection',
                                    'after-live-replacement-rejection', 'after-unaffected-call', 'before-test-owned-expiry'],
                       'unaffected': ['unaffected-new-call'], 'replacement': ['replacement-after-authoritative-absence']}
    for name, call in CALLS.items():
        work = [(text, stamp) for text, stamp in downstream if field(text, 'Call-ID') == call['call_id'] and tag(field(text, 'From')) == call['from_tag']]
        invites = [text for text, _ in work if text.startswith('INVITE ')]
        assert invites and all(field(text, 'CSeq') == f'{call["invite_cseq"]} INVITE' for text in invites), f'{name}: blocked or wrong-transaction INVITE reached peer'
        branches = {re.search(r'(?i)\bbranch=([^;\s,]+)', values[0]).group(1)
                    for text in invites for values in [re.findall(r'(?im)^Via:\s*([^\r\n]+)', text)]}
        assert len(branches) == 1 and not (branches & all_branches), f'{name}: duplicate/reused logical downstream SIP branch'
        all_branches.update(branches)
        methods = [text.split(' ', 1)[0] for text, _ in work]
        required_methods = {'INVITE', 'ACK'} if name == 'original' else {'INVITE', 'ACK', 'BYE'}
        assert set(methods) == required_methods and methods.index('INVITE') < methods.index('ACK'), f'{name}: signaling setup/teardown mismatch'
        if name == 'original':
            assert all(stamp <= WINDOWS['active_at_unix'] for _, stamp in work), 'crashed original INVITE or failed ACK was replayed downstream'
        else:
            assert methods.index('ACK') < methods.index('BYE'), f'{name}: teardown preceded ACK'
            assert any(text.startswith('SIP/2.0 200 ') and field(text, 'Call-ID') == call['call_id']
                       and tag(field(text, 'From')) == call['from_tag'] and field(text, 'CSeq') == f'{call["invite_cseq"] + 1} BYE'
                       for text in upstream), f'{name}: independent capture missed BYE/200'
        phases = [proof for proof in ECHOES if proof['name'] == name]
        assert [proof['phase'] for proof in phases] == expected_phases[name], f'{name}: missing fresh audio proof phase'
        ports_by_leg = {}
        legs = [(SOURCE[0], RELAY[0]), (RELAY[0], PEER[0]), (PEER[0], RELAY[0]), (RELAY[0], SOURCE[0])]
        for proof in phases:
            sample = bytes.fromhex(proof['payload_hex'])
            media = [(src, dst, sport, dport) for src, dst, sport, dport, data, _ in relay_packets
                     if len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 0x7f == 0 and data[12:172] == sample]
            for src, dst in legs:
                ports = {(sport, dport) for source, destination, sport, dport in media
                         if source == src and destination == dst and (30000 <= sport <= 30100 or 30000 <= dport <= 30100)}
                assert ports, f'{name}/{proof["phase"]}: missing real RTP leg {src}->{dst}'
                if (src, dst) in ports_by_leg:
                    assert ports == ports_by_leg[(src, dst)], f'{name}: relay/media ports changed across crash'
                else:
                    ports_by_leg[(src, dst)] = ports
            assert any(src == SOURCE[0] and dst == RELAY[0] and sport == call['client_rtp_port'] and dport == call['relay_endpoint'][1]
                       for src, dst, sport, dport in media), f'{name}: audio bypassed negotiated relay endpoint'
        summary[name] = {'call_id': call['call_id'], 'from_tag': call['from_tag'], 'logical_branches': sorted(branches),
                         'media_phases': expected_phases[name], 'relay_endpoint': call['relay_endpoint'],
                         'rtp_ports': [{'source': src, 'destination': dst, 'ports': sorted(ports)} for (src, dst), ports in ports_by_leg.items()]}
    save('capture-summary', {'calls': summary, 'native_sequence': actual, 'native_queries': [value for _, value, _ in queries],
                             'native_query_cookies': [cookie.decode() for cookie, _, _ in queries],
                             'post_absence_offer_cookie': native[7][0].decode(),
                             'native_live_query_result': 'ok', 'native_absence_query_result': absence_reply,
                             'probe_owned_expiry': cleanup_request, 'probe_owned_expiry_cookie': cleanup_cookie.decode()})


def no_leaks():
    assert len(CALLS) == 3 and all(call.get('removed') for call in CALLS.values()), 'required call cleanup not proved'
    for call_id in {call['call_id'] for call in CALLS.values()}:
        assert absent(call_id), 'actual relay still has a tested call after final teardown'


def main():
    global SIP
    SIP = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    SIP.bind(SOURCE)
    steps = [('readiness', readiness), ('real-media-before-crash', establish),
             ('restart-survives-without-native-replay', restarted), ('same-tag-retry-rejected-without-ng', reject_same_tag),
             ('different-tag-blocked-by-live-recovery-query', reject_live_replacement),
             ('unaffected-call-and-original-media', unaffected), ('test-owned-expiry-and-new-owner-admission', expire_and_reclaim)]
    try:
        for name, fn in steps:
            if not base.case(name, fn):
                save('probe-failed', {'phase': name, 'failed_at_unix': time.time()})
                break
        base.case('independent-restart-ng-sip-and-media-captures', lambda: poll_capture(capture_assertions, stable=1, timeout=6))
        base.case('no-real-relay-leaks', no_leaks)
    finally:
        if ORIGINAL is not None:
            ORIGINAL.close()
        SIP.close()
    save('calls', CALLS)
    save('echoes', ECHOES)
    save('attempts', ATTEMPTS)
    save('windows', WINDOWS)
    save('results', base.RESULTS)
    failures = sum(result['error'] is not None for result in base.RESULTS)
    suite = ET.Element('testsuite', name='ksip-media-restart', tests=str(len(base.RESULTS)), failures=str(failures))
    for result in base.RESULTS:
        node = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
        if result['error']:
            ET.SubElement(node, 'failure', message='assertion failed').text = result['error']
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    print(f'RESULT tests={len(base.RESULTS)} failures={failures}', flush=True)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
