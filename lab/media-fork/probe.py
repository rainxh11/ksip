"""One real forked SIP call and observable RTPengine branch teardown."""
import json
import os
import re
import secrets
import select
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

KSIP = ('172.29.98.10', 5060)
SOURCE = ('172.29.98.20', 5061)
RELAY = ('172.29.98.13', 2223)
PEERS = {'a': '172.29.98.11', 'b': '172.29.98.12'}


def control(name, action='status', at=None):
    with socket.create_connection((PEERS[name], 9000), timeout=1) as conn:
        conn.sendall((json.dumps({'action': action, 'at': at}) + '\n').encode())
        result = json.loads(conn.makefile('rb').readline(4096))
        assert result.get('ok'), 'peer rejected control'
        return result


def field(text, name):
    found = re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', text)
    assert len(found) == 1, f'invalid {name} count'
    return found[0].strip()


def media_port(text):
    body = text.split('\r\n\r\n', 1)[1]
    address = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', body)
    audio = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)', body)
    assert address and address.group(1) == RELAY[0] and audio, 'response SDP does not point to relay PCMU'
    port = int(audio.group(1))
    assert 30000 <= port <= 30100, 'response SDP port outside relay range'
    return port


def request(method, call, via_branch, to, uri, route='', body='', cseq=1):
    extra = 'Content-Type: application/sdp\r\n' if body else ''
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={via_branch};rport\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag={call[1]}\r\nTo: {to}\r\n'
            f'Call-ID: {call[0]}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n{route}'
            f'Max-Forwards: 70\r\n{extra}Content-Length: {len(body.encode())}\r\n\r\n{body}').encode()


def ng_query(call_id):
    cookie = secrets.token_hex(12)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto((cookie + ' ' + json.dumps({'command': 'query', 'call-id': call_id})).encode(), RELAY)
        data, remote = sock.recvfrom(65535)
        assert remote == RELAY
        prefix, payload = data.split(b' ', 1)
        assert prefix.decode() == cookie
        return json.loads(payload)


def relay_id(branch):
    return 'ksip-fork-' + branch


def absent(branch):
    result = ng_query(relay_id(branch))
    return result.get('result') == 'error' and 'unknown call-id' in result.get('error-reason', '').lower()


class Lab:
    def __init__(self):
        self.sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sip.bind(SOURCE)
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp.bind((SOURCE[0], 12000))
        self.tap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tap.bind((SOURCE[0], 19002))
        self.responses = []
        self.operations = []
        self.tap_ready = False
        self.port = None
        self.sent = 0
        self.winner = 0
        self.loser = 0
        self.next_packet = time.monotonic()

    def step(self):
        now = time.monotonic()
        if self.port is not None and now >= self.next_packet:
            packet = struct.pack('!BBHII', 0x80, 0, self.sent & 65535, self.sent * 160, 0x12345678) + bytes([0x93]) * 160
            self.rtp.sendto(packet, (RELAY[0], self.port))
            self.sent += 1
            self.next_packet = now + .02
        ready, _, _ = select.select([self.sip, self.rtp, self.tap], [], [], .02)
        if self.sip in ready:
            data, peer = self.sip.recvfrom(16385)
            assert peer == KSIP and len(data) <= 16384
            self.responses.append(data.decode('ascii'))
        if self.rtp in ready:
            data, peer = self.rtp.recvfrom(4096)
            assert peer[0] == RELAY[0], 'RTP bypassed relay'
            if len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 127 == 0:
                if data[-160:] == bytes([0x91]) * 160:
                    self.winner += 1
                if data[-160:] == bytes([0x92]) * 160:
                    self.loser += 1
        if self.tap in ready:
            data, peer = self.tap.recvfrom(1024)
            if peer[0] == RELAY[0]:
                message = json.loads(data)
                if message.get('ready') is True:
                    self.tap_ready = True
                elif message.get('command') in ('offer', 'answer', 'delete'):
                    assert message.get('isolated') is True, 'shared or unexpected relay call identity'
                    self.operations.append(message)

    def wait(self, condition, error, timeout=8):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.step()
            if condition():
                return
        raise AssertionError(error)

    def dialog_reply(self, name):
        matches = [text for text in self.responses if text.startswith('SIP/2.0 200 ')
                   and field(text, 'CSeq') == '1 INVITE'
                   and ';tag=fork-' + name in field(text, 'To')]
        return matches[0] if matches else None

    def early_reply(self, name):
        matches = [text for text in self.responses if text.startswith('SIP/2.0 183 ')
                   and field(text, 'CSeq') == '1 INVITE'
                   and ';tag=fork-' + name in field(text, 'To')]
        return matches[0] if matches else None

    def reply(self, code, method):
        for text in self.responses:
            if text.startswith(f'SIP/2.0 {code} ') and field(text, 'CSeq').endswith(' ' + method):
                return text
        return None

    def operation(self, command, branch):
        return any(o.get('command') == command and o.get('branch') == branch and o.get('result') == 'ok' for o in self.operations)

    def teardown(self, a, b, answered_branches):
        for branch in (a, b):
            self.wait(lambda: any(o['command'] == 'delete' and o['branch'] == branch
                                  and not o['tagged'] and o['result'] == 'ok' for o in self.operations),
                      'sealed branch cleanup missing', 38)
            ops = [(o['command'], o['tagged'], o['result']) for o in self.operations if o['branch'] == branch]
            expected = [('offer', False, 'ok')]
            if branch in answered_branches:
                expected.extend([('answer', True, 'ok'), ('delete', True, 'ok')])
            expected.append(('delete', False, 'ok'))
            assert ops == expected, f'unexpected relay operations {ops}'
            assert absent(branch), 'relay session survives final cleanup'


def main():
    if os.environ.get('KSIP_MEDIA_FORK_SCENARIO') in ('prack-a', 'prack-b'):
        from reliable import run
        return run(os.environ['KSIP_MEDIA_FORK_SCENARIO'])
    lab = Lab()
    lab.wait(lambda: lab.tap_ready, 'NG observer not ready')
    end = time.monotonic() + 10
    while True:
        try:
            control('a'); control('b')
            if ng_query('fork-readiness.invalid').get('result') == 'error':
                break
        except OSError:
            pass
        if time.monotonic() >= end:
            raise AssertionError('relay or endpoints not ready')
        lab.step()

    nonce = secrets.token_hex(12)
    call = (f'fork-{nonce}@lab.invalid', f'caller-{nonce}')
    branch = f'z9hG4bK-client-{nonce}'
    to = '<sip:111@sip.lab.invalid>'
    uri = 'sip:111@sip.lab.invalid'
    offer = ('v=0\r\no=caller 1 1 IN IP4 172.29.98.20\r\ns=lab\r\nc=IN IP4 172.29.98.20\r\nt=0 0\r\n'
             'm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
    lab.sip.sendto(request('INVITE', call, branch, to, uri, body=offer), KSIP)
    lab.wait(lambda: 'INVITE' in control('a')['events'] and 'INVITE' in control('b')['events'], 'both real fork INVITEs not received', 12)
    a, b = control('a'), control('b')
    assert a['branch'] != b['branch'] and a['port'] != b['port'], 'fork branches did not receive independent offers'
    lab.wait(lambda: lab.operation('offer', a['branch']) and lab.operation('offer', b['branch']), 'successful branch-specific NG offers not observed')
    for leg in (a, b):
        assert ng_query(relay_id(leg['branch'])).get('result') == 'ok', 'missing independent offer'
    control('a', '180'); control('b', '180')
    lab.wait(lambda: lab.reply(180, 'INVITE'), 'no provisional response')
    scenario = os.environ.get('KSIP_MEDIA_FORK_SCENARIO', 'baseline')
    assert scenario in ('baseline', 'late-200', 'overlap', 'caller-cancel', 'cancel-timeout',
                        'early', 'early-loser'), 'unknown scenario'
    if scenario in ('caller-cancel', 'cancel-timeout'):
        started = time.monotonic()
        lab.sip.sendto(request('CANCEL', call, branch, to, uri), KSIP)
        lab.wait(lambda: lab.reply(200, 'CANCEL'), 'caller CANCEL not acknowledged')
        assert field(lab.reply(200, 'CANCEL'), 'Call-ID') == call[0]
        for leg in ('a', 'b'):
            lab.wait(lambda: 'CANCEL' in control(leg)['events'], 'branch CANCEL missing')
            assert 'BAD_CANCEL_BRANCH' not in control(leg)['events']
        if scenario == 'cancel-timeout':
            # Both peers acknowledge CANCEL but omit the INVITE final. Neither
            # late ringing response can start a fresh Timer C window.
            lab.wait(lambda: time.monotonic() >= started + 2, 'late ringing delay')
            ringing = sum(r.startswith('SIP/2.0 180 ') for r in lab.responses)
            for leg in ('a', 'b'):
                control(leg, '180')
            lab.wait(lambda: sum(r.startswith('SIP/2.0 180 ') for r in lab.responses) == ringing + 2,
                     'late provisional missing')
            lab.wait(lambda: lab.reply(408, 'INVITE'), 'cancelled branches never timed out', 33)
            elapsed = time.monotonic() - started
            assert 31.8 <= elapsed <= 34, elapsed
            final = lab.reply(408, 'INVITE')
            assert field(final, 'Call-ID') == call[0] and field(final, 'CSeq') == '1 INVITE'
            lab.sip.sendto(request('ACK', call, branch, field(final, 'To'), uri), KSIP)
            lab.teardown(a['branch'], b['branch'], set())
            finals = [r for r in lab.responses if not r.startswith('SIP/2.0 1')
                      and field(r, 'CSeq') == '1 INVITE']
            assert finals == [final], 'unexpected or repeated INVITE final'
            for leg in ('a', 'b'):
                events = control(leg)['events']
                assert events.count('CANCEL') == 1 and 'ACK' not in events, events
            print(f'PASS both CANCELs acknowledged, one 408 at {elapsed:.3f}s, both relays gone', flush=True)
            return
        control('a', '487')
        lab.wait(lambda: 'ACK' in control('a')['events'], 'first 487 not ACKed')
        assert not lab.reply(487, 'INVITE'), 'final forwarded before second termination'
        control('b', '487')
        lab.wait(lambda: 'ACK' in control('b')['events'], 'second 487 not ACKed')
        lab.wait(lambda: lab.reply(487, 'INVITE'), 'aggregate 487 missing')
        final = lab.reply(487, 'INVITE')
        assert field(final, 'Call-ID') == call[0] and field(final, 'CSeq') == '1 INVITE'
        lab.sip.sendto(request('ACK', call, branch, field(final, 'To'), uri), KSIP)
        lab.teardown(a['branch'], b['branch'], set())
        assert not lab.reply(200, 'INVITE'), 'caller got an unsolicited answer'
        assert len([r for r in lab.responses if r.startswith('SIP/2.0 487 ')]) == 1
        print('PASS caller CANCEL, two branch 487 ACKs, one aggregate 487 and independent relay cleanup', flush=True)
        return
    early = None
    if scenario == 'early-loser':
        control('b', '183')
        lab.wait(lambda: lab.early_reply('b'), 'losing 183 missing')
        provisional = lab.early_reply('b')
        assert field(provisional, 'Call-ID') == call[0]
        lab.port = media_port(provisional)
        lab.wait(lambda: lab.operation('answer', b['branch']), 'loser NG answer missing')
        lab.wait(lambda: lab.loser >= 10 and control('b')['received'] >= 10,
                 'no bidirectional PCMU through provisional loser')
        assert not lab.reply(200, 'INVITE')
        print(f"PASS provisional B before A answered, caller-rx={lab.loser} peer-rx={control('b')['received']}", flush=True)
    if scenario == 'early':
        control('a', '183')
        lab.wait(lambda: lab.early_reply('a'), 'tagged early SDP missing')
        early = lab.early_reply('a')
        assert field(early, 'Call-ID') == call[0], 'early Call-ID mismatch'
        lab.port = media_port(early)
        lab.wait(lambda: lab.operation('answer', a['branch']), 'early NG answer missing')
        lab.wait(lambda: lab.winner >= 10 and control('a')['received'] >= 10,
                 'bidirectional early PCMU missing')
        assert not lab.reply(200, 'INVITE'), 'final response arrived before early media'
        assert 'sent-200' not in [e['event'] for e in control('a')['timeline']], 'peer sent final before early media'
        print(f"PASS 183 before 200, early PCMU caller-rx={lab.winner} peer-rx={control('a')['received']}", flush=True)
    if scenario == 'overlap':
        # Both containers use the host monotonic clock. Release both finals
        # before the caller ACKs either one, independent of arrival order.
        at = time.monotonic() + .15
        with ThreadPoolExecutor(max_workers=2) as pool:
            sends = [pool.submit(control, name, '200', at) for name in ('a', 'b')]
            for send in sends:
                send.result(timeout=2)
        lab.wait(lambda: lab.dialog_reply('a') and lab.dialog_reply('b'), 'two overlapping finals missing')
        stamps = [next(e['at'] for e in control(name)['timeline'] if e['event'] == 'sent-200')
                  for name in ('a', 'b')]
        assert abs(stamps[0] - stamps[1]) <= .05, 'final responses did not overlap'
    else:
        control('a', '200')
        lab.wait(lambda: lab.dialog_reply('a'), 'winner 200 SDP not received')
    final = lab.dialog_reply('a')
    assert ';tag=fork-a' in field(final, 'To'), 'wrong winner dialog'
    if scenario == 'early-loser':
        assert media_port(final) != lab.port, 'winner inherited losing port'
    if early is not None:
        assert field(final, 'To') == field(early, 'To'), 'final dialog tag differs from early dialog'
        assert final.split('\r\n\r\n', 1)[1] == early.split('\r\n\r\n', 1)[1], 'final relay SDP differs from early SDP'
        assert media_port(final) == lab.port, 'final relay port differs from early media'
    lab.port = media_port(final)
    target = re.search(r'<(sip:[^>]+)>', field(final, 'Contact'))
    assert target and target.group(1) == 'sip:111@172.29.98.11:5060', 'wrong dialog contact'
    route = field(final, 'Record-Route')
    assert route == '<sip:172.29.98.10:5060;lr>', 'wrong dialog route'
    route = f'Route: {route}\r\n'
    dialog_to = field(final, 'To')
    lab.sip.sendto(request('ACK', call, f'z9hG4bK-ack-{nonce}', dialog_to, target.group(1), route), KSIP)
    lab.wait(lambda: 'ACK' in control('a')['events'], 'winner ACK missing')
    if scenario != 'overlap':
        lab.wait(lambda: 'CANCEL' in control('b')['events'], 'sibling CANCEL missing')
        assert 'CANCEL' not in control('a')['events'], 'winner cancelled'
    assert all('BAD_CANCEL_BRANCH' not in control(name)['events'] for name in ('a', 'b')), 'wrong CANCEL branch'
    lab.wait(lambda: lab.operation('answer', a['branch']), 'winner NG answer not observed')
    lab.wait(lambda: lab.winner >= 10 and control('a')['received'] >= 10, 'winner bidirectional RTP missing')
    if scenario in ('late-200', 'overlap'):
        if scenario == 'late-200':
            # A genuinely late 2xx: the losing UAS first receives the real CANCEL.
            delay = time.monotonic() + .5
            while time.monotonic() < delay:
                lab.step()
            control('b', '200')
            lab.wait(lambda: lab.dialog_reply('b'), 'late second dialog 200 missing')
            bstate = control('b')
            cancel_at = next(e['at'] for e in bstate['timeline'] if e['event'] == 'CANCEL')
            sent_at = next(e['at'] for e in bstate['timeline'] if e['event'] == 'sent-200')
            assert sent_at - cancel_at >= .4, 'second 200 was not delayed after CANCEL'
        second = lab.dialog_reply('b')
        assert field(second, 'Call-ID') == call[0] and field(final, 'Call-ID') == call[0], 'dialog Call-ID mismatch'
        second_to = field(second, 'To')
        assert second_to != dialog_to and ';tag=fork-b' in second_to, 'second dialog tag invalid'
        second_target = re.search(r'<(sip:[^>]+)>', field(second, 'Contact'))
        assert second_target and second_target.group(1) == 'sip:111@172.29.98.12:5060', 'second dialog contact invalid'
        second_route = field(second, 'Record-Route')
        assert second_route == '<sip:172.29.98.10:5060;lr>', 'second dialog route invalid'
        second_port = media_port(second)
        lab.sip.sendto(request('ACK', call, f'z9hG4bK-ack-b-{nonce}', second_to,
                               second_target.group(1), f'Route: {second_route}\r\n'), KSIP)
        lab.wait(lambda: 'ACK' in control('b')['events'], 'second dialog ACK missing')
        lab.wait(lambda: lab.operation('answer', b['branch']), 'second branch answer missing')
        for name in ('a', 'b'):
            state = control(name)
            assert 'BYE' not in state['events'], 'proxy generated unsolicited BYE'
            assert any(e['event'] == 'ACK' and ';tag=fork-' + name in e['to']
                       for e in state['timeline']), 'dialog ACK identity mismatch'
        assert not lab.operation('delete', a['branch']) and not lab.operation('delete', b['branch']), 'answered branch deleted before BYE'
        assert second_port != lab.port, 'two answered branches share a caller port'
        assert all(ng_query(relay_id(leg['branch'])).get('result') == 'ok' for leg in (a, b)), 'relay session missing after both answers'
        lab.port = second_port
        lab.wait(lambda: lab.loser >= 10 and control('b')['received'] >= 10, 'second bidirectional media missing')
        lab.sip.sendto(request('BYE', call, f'z9hG4bK-bye-b-{nonce}', second_to,
                               second_target.group(1), f'Route: {second_route}\r\n', cseq=2), KSIP)
        lab.wait(lambda: 'BYE' in control('b')['events'] and any(
            text.startswith('SIP/2.0 200 ') and field(text, 'CSeq') == '2 BYE'
            and field(text, 'To') == second_to and field(text, 'Call-ID') == call[0]
            for text in lab.responses), 'second dialog BYE/200 missing')
        lab.wait(lambda: lab.operation('delete', b['branch']), 'second branch delete missing', 38)
        assert not lab.operation('delete', a['branch']), 'remaining branch deleted prematurely'
        assert ng_query(relay_id(a['branch'])).get('result') == 'ok', 'remaining relay session lost'
        assert absent(b['branch']), 'second relay session survived BYE'
        lab.port = media_port(final)
        before = (lab.winner, control('a')['received'])
        lab.wait(lambda: lab.winner > before[0] + 10 and control('a')['received'] > before[1] + 10,
                 'remaining dialog media stopped after sibling BYE')
        lab.sip.sendto(request('BYE', call, f'z9hG4bK-bye-a-{nonce}', dialog_to,
                               target.group(1), route, cseq=3), KSIP)
        lab.wait(lambda: 'BYE' in control('a')['events'] and any(
            text.startswith('SIP/2.0 200 ') and field(text, 'CSeq') == '3 BYE'
            and field(text, 'To') == dialog_to and field(text, 'Call-ID') == call[0] for text in lab.responses),
            'remaining dialog BYE/200 missing')
        lab.wait(lambda: lab.operation('delete', a['branch']), 'remaining branch delete missing', 38)
        lab.teardown(a['branch'], b['branch'], {a['branch'], b['branch']})
        for name in ('a', 'b'):
            state = control(name)
            assert sum(e['event'] == 'BYE' for e in state['timeline']) == 1, 'unexpected BYE count'
            assert any(e['event'] == 'BYE' and ';tag=fork-' + name in e['to']
                       for e in state['timeline']), 'BYE dialog identity mismatch'
        print(f'PASS {scenario}, two ACK/BYE dialogs, sibling cleanup and surviving PCMU', flush=True)
        return
    # Deliberately delay the real loser final after the actual CANCEL.
    delay = time.monotonic() + .5
    while time.monotonic() < delay:
        lab.step()
    control('b', '487')
    lab.wait(lambda: 'ACK' in control('b')['events'], 'loser 487 transaction ACK missing')
    lab.wait(lambda: lab.operation('delete', b['branch']), 'successful loser branch NG delete not observed', 38)
    control('b', 'start-rtp')
    # Let packets sent before the successful delete clear both queues.
    end = time.monotonic() + .15
    while time.monotonic() < end:
        lab.step()
    losing_rx = lab.loser
    losing_peer = control('b')
    before = (lab.winner, control('a')['received'])
    lab.wait(lambda: control('b')['sent'] >= losing_peer['sent'] + 20, 'loser did not probe deleted relay port')
    lab.wait(lambda: lab.winner > before[0] + 10 and control('a')['received'] > before[1] + 10, 'winner media stopped after loser cleanup')
    if scenario == 'early-loser':
        assert lab.loser == losing_rx and control('b')['received'] == losing_peer['received'], 'losing media still active after delete'
        print('PASS cancelled early media stopped despite 20 more packets from B, winner still active', flush=True)
    else:
        assert lab.loser == 0 and control('b')['received'] == 0, 'unanswered loser unexpectedly carried RTP'
    assert ng_query(relay_id(a['branch'])).get('result') == 'ok', 'winner relay session lost'
    assert absent(b['branch']), 'loser relay session survived branch delete'
    print(f'PASS two offers, loser CANCEL/487/delete, ongoing winner PCMU caller-rx={lab.winner} peer-rx={control("a")["received"]}', flush=True)
    lab.sip.sendto(request('BYE', call, f'z9hG4bK-bye-{nonce}', dialog_to, target.group(1), route, cseq=2), KSIP)
    lab.wait(lambda: lab.reply(200, 'BYE') and 'BYE' in control('a')['events'], 'winner BYE/200 missing')
    lab.wait(lambda: lab.operation('delete', a['branch']), 'successful winner branch NG delete not observed', 38)
    answered = {a['branch'], b['branch']} if scenario == 'early-loser' else {a['branch']}
    lab.teardown(a['branch'], b['branch'], answered)
    print('PASS winner BYE/200, branch delete and relay call absence', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, ValueError, KeyError, IndexError) as error:
        raise SystemExit(f'FAIL {error}') from None
