"""Opt-in reliable early SDP/PRACK forks using the existing real relay lab."""
import json
import re
import secrets
import select
import struct
import time

from probe import (KSIP, PEERS, RELAY, Lab, absent, control, field, media_port,
                   ng_query, relay_id, request)


class ReliableLab(Lab):
    def __init__(self):
        super().__init__()
        self.ports = {}
        self.sent_by = {'a': 0, 'b': 0}
        self.received_by = {'a': 0, 'b': 0}
        self.observed_ports = {'a': set(), 'b': set()}

    def step(self):
        now = time.monotonic()
        if self.ports and now >= self.next_packet:
            for name, port in self.ports.items():
                sequence = self.sent_by[name]
                packet = struct.pack('!BBHII', 0x80, 0, sequence & 65535, sequence * 160, 0x12345678) + bytes([0x93]) * 160
                self.rtp.sendto(packet, (RELAY[0], port))
                self.sent_by[name] += 1
                self.sent += 1
            self.next_packet = now + .02
        ready, _, _ = select.select([self.sip, self.rtp, self.tap], [], [], .02)
        if self.sip in ready:
            data, sender = self.sip.recvfrom(16385)
            assert sender == KSIP and len(data) <= 16384, 'SIP bypassed native proxy or exceeded bound'
            text = data.decode('ascii')
            assert int(field(text, 'Content-Length')) == len(text.partition('\r\n\r\n')[2].encode()), 'SIP response length mismatch'
            assert len(self.responses) < 256, 'SIP response history bound exceeded'
            self.responses.append(text)
        if self.rtp in ready:
            data, sender = self.rtp.recvfrom(4096)
            assert sender[0] == RELAY[0] and 30000 <= sender[1] <= 30100, 'PCMU bypassed bounded real relay'
            if len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 127 == 0:
                for name, marker in (('a', 0x91), ('b', 0x92)):
                    if data[-160:] == bytes([marker]) * 160:
                        self.received_by[name] += 1
                        self.observed_ports[name].add(sender[1])
                        if name == 'a':
                            self.winner += 1
                        else:
                            self.loser += 1
        if self.tap in ready:
            data, sender = self.tap.recvfrom(1024)
            if sender[0] == RELAY[0]:
                value = json.loads(data)
                if value.get('ready') is True:
                    self.tap_ready = True
                elif value.get('command') in ('offer', 'answer', 'delete'):
                    assert value.get('isolated') is True, 'NG observer saw shared/stray branch identity'
                    assert len(self.operations) < 32, 'NG operation history bound exceeded'
                    self.operations.append(value)

    def prack_reply(self, name):
        return next((text for text in self.responses if text.startswith('SIP/2.0 200 ')
                     and field(text, 'CSeq') == '2 PRACK' and field(text, 'To').endswith(';tag=fork-' + name)), None)

    def count_183(self, name):
        return sum(text.startswith('SIP/2.0 183 ') and field(text, 'CSeq') == '1 INVITE'
                   and field(text, 'To').endswith(';tag=fork-' + name) for text in self.responses)

    def phase(self, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.step()


def dialog(provisional, name, call):
    assert field(provisional, 'Call-ID') == call[0] and field(provisional, 'CSeq') == '1 INVITE'
    assert field(provisional, 'From') == f'<sip:caller@sip.lab.invalid>;tag={call[1]}'
    assert field(provisional, 'To').endswith(';tag=fork-' + name), 'early branch tag mismatched'
    assert field(provisional, 'Require').lower() == '100rel' and field(provisional, 'RSeq') == '17', 'reliable provisional metadata missing'
    target = re.search(r'<(sip:[^>]+)>', field(provisional, 'Contact'))
    assert target and target.group(1) == f'sip:111@{PEERS[name]}:5060', 'early Contact selected another endpoint'
    route = field(provisional, 'Record-Route')
    assert route == '<sip:172.29.98.10:5060;lr>', 'early route set changed'
    return {'to': field(provisional, 'To'), 'target': target.group(1), 'route': f'Route: {route}\r\n',
            'port': media_port(provisional), 'response': provisional}


def prack(call, name, target, body=''):
    branch = f'z9hG4bK-prack-{name}-' + secrets.token_hex(12)
    packet = request('PRACK', call, branch, target['to'], target['target'], target['route'], body=body, cseq=2)
    packet = packet.replace(b'CSeq: 2 PRACK\r\n', b'CSeq: 2 PRACK\r\nRAck: 17 1 INVITE\r\n', 1)
    return packet, branch


def unique_operations(lab, branches):
    for branch in branches:
        work = [(item['command'], item['tagged'], item['result']) for item in lab.operations if item['branch'] == branch]
        assert work == [('offer', False, 'ok'), ('answer', True, 'ok')], f'PRACK/retransmission repeated media effect: {work}'


def run(scenario):
    assert scenario in ('prack-a', 'prack-b')
    selected = scenario[-1]
    losing = 'b' if selected == 'a' else 'a'
    lab = ReliableLab()
    try:
        lab.wait(lambda: lab.tap_ready, 'real NG observer not ready')
        deadline = time.monotonic() + 10
        while True:
            try:
                control('a'); control('b')
                if ng_query('fork-reliable-readiness.invalid').get('result') == 'error':
                    break
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise AssertionError('reliable peers/relay readiness deadline')
            lab.step()
        nonce = secrets.token_hex(12)
        call = (f'fork-reliable-{nonce}@lab.invalid', f'caller-{nonce}')
        caller_branch = f'z9hG4bK-reliable-client-{nonce}'
        to = '<sip:111@sip.lab.invalid>'
        uri = 'sip:111@sip.lab.invalid'
        offer = ('v=0\r\no=caller 1 1 IN IP4 172.29.98.20\r\ns=lab reliable\r\nc=IN IP4 172.29.98.20\r\nt=0 0\r\n'
                 'm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
        invite = request('INVITE', call, caller_branch, to, uri, body=offer)
        invite = invite.replace(b'Max-Forwards: 70\r\n', b'Max-Forwards: 70\r\nRequire: 100rel\r\n', 1)
        lab.sip.sendto(invite, KSIP)
        lab.wait(lambda: 'INVITE' in control('a')['events'] and 'INVITE' in control('b')['events'],
                 'both actual reliable media fork INVITEs missing', 12)
        states = {name: control(name) for name in ('a', 'b')}
        assert states['a']['branch'] != states['b']['branch'] and states['a']['port'] != states['b']['port'], 'branches shared offer identity or relay port'
        branches = {name: state['branch'] for name, state in states.items()}
        lab.wait(lambda: all(lab.operation('offer', branch) for branch in branches.values()), 'real branch offers not observed')
        assert all(ng_query(relay_id(branch)).get('result') == 'ok' for branch in branches.values()), 'independent offer missing at real relay'
        for name in ('a', 'b'):
            control(name, 'reliable-early')
        lab.wait(lambda: all(lab.early_reply(name) for name in ('a', 'b')), 'both rewritten reliable183 responses did not reach caller')
        early = {name: dialog(lab.early_reply(name), name, call) for name in ('a', 'b')}
        assert early['a']['port'] != early['b']['port'], 'reliable early answers shared caller relay port'
        lab.ports.update({name: value['port'] for name, value in early.items()})
        lab.wait(lambda: all(lab.operation('answer', branch) for branch in branches.values()), 'both successful real NG answers missing')
        lab.wait(lambda: all(lab.received_by[name] >= 10 and control(name)['received'] >= 10 for name in ('a', 'b')),
                 'both reliable early branches lack real bidirectional PCMU')
        assert all(lab.observed_ports[name] == {early[name]['port']} for name in ('a', 'b')), 'early PCMU came from another relay session port'
        assert not lab.reply(200, 'INVITE'), 'winner answered before both reliable early media proofs'
        print(f'PASS {scenario} both reliable183 SDP answers and bidirectional early PCMU on distinct ports', flush=True)
        packets = {}
        via_branches = {}
        for name in ('a', 'b'):
            packets[name], via_branches[name] = prack(call, name, early[name])
            lab.sip.sendto(packets[name], KSIP)
        assert via_branches['a'] != via_branches['b'], 'sibling PRACKs shared caller transaction branch'
        lab.wait(lambda: all(lab.prack_reply(name) for name in ('a', 'b')),
                 'bodyless PRACK200 replies did not preserve both equal-CSeq branch identities')
        for name in ('a', 'b'):
            reply = lab.prack_reply(name)
            assert field(reply, 'Call-ID') == call[0] and field(reply, 'From') == f'<sip:caller@sip.lab.invalid>;tag={call[1]}'
            assert reply.partition('\r\n\r\n')[2] == '' and field(reply, 'Content-Length') == '0'
            assert not re.search(r'(?im)^Content-Type:', reply), 'PRACK200 carried media metadata/body'
            state = control(name)
            assert state['reliable']['rseq'] == 17 and state['reliable']['prack_ok'], 'peer did not validate its own PRACK'
            assert state['reliable']['invalid_pracks'] == 0 and state['reliable']['prack_count'] == 1, 'PRACK crossed peers or was delivered twice'
            assert state['reliable']['prack_branch'] != branches[name], 'PRACK reused INVITE native branch'
        assert control('a')['reliable']['prack_branch'] != control('b')['reliable']['prack_branch'], 'sibling PRACK native branches collided'
        counts = {name: lab.count_183(name) for name in ('a', 'b')}
        for name in ('a', 'b'):
            control(name, 'reliable-early')
        lab.wait(lambda: all(lab.count_183(name) > counts[name] for name in ('a', 'b')), 'reliable183 retransmission was not replayed')
        for name in ('a', 'b'):
            copies = [text for text in lab.responses if text.startswith('SIP/2.0 183 ')
                      and field(text, 'To') == early[name]['to'] and field(text, 'CSeq') == '1 INVITE']
            assert all(text == early[name]['response'] for text in copies), 'reliable retransmission changed rewritten headers/SDP'
            before = sum(text == lab.prack_reply(name) for text in lab.responses)
            lab.sip.sendto(packets[name], KSIP)
            lab.wait(lambda: sum(text == lab.prack_reply(name) for text in lab.responses) > before, 'PRACK200 retransmission cache missing')
            assert control(name)['reliable']['prack_count'] == 1, 'caller retransmission caused another upstream PRACK'
        lab.phase(.15)
        unique_operations(lab, branches.values())
        print(f'PASS {scenario} equal-CSeq2/RSeq17 PRACKs, identity checks,183 replay, cached200 and no new NG work', flush=True)
        finish(lab, scenario, selected, losing, call, nonce, early, branches)
    finally:
        lab.sip.close()
        lab.rtp.close()
        lab.tap.close()


def finish(lab, scenario, selected, losing, call, nonce, early, branches):
    control(selected, '200')
    lab.wait(lambda: lab.dialog_reply(selected), 'selected winner final200 missing')
    final = lab.dialog_reply(selected)
    assert field(final, 'Call-ID') == call[0] and field(final, 'To') == early[selected]['to']
    assert final.partition('\r\n\r\n')[2] == early[selected]['response'].partition('\r\n\r\n')[2], 'winner final changed committed early SDP'
    assert media_port(final) == early[selected]['port'], 'winner final changed relay port'
    assert not re.search(r'(?im)^(RSeq|Require):', final), 'final200 inherited stale reliable183 headers'
    lab.sip.sendto(request('ACK', call, f'z9hG4bK-reliable-ack-{nonce}', early[selected]['to'],
                           early[selected]['target'], early[selected]['route']), KSIP)
    lab.wait(lambda: 'ACK' in control(selected)['events'], 'winner ACK1 missing after PRACK2')
    assert any(item['event'] == 'ACK' and item['to'] == early[selected]['to'] for item in control(selected)['timeline']), 'winner ACK used another dialog tag'
    lab.wait(lambda: 'CANCEL' in control(losing)['events'], 'losing sibling CANCEL missing')
    assert 'CANCEL' not in control(selected)['events'], 'winner received sibling CANCEL'
    assert all('BAD_CANCEL_BRANCH' not in control(name)['events'] for name in ('a', 'b')), 'CANCEL selected wrong branch'
    control(losing, '487')
    lab.wait(lambda: 'ACK' in control(losing)['events'], 'loser487 native transaction ACK missing')
    lab.wait(lambda: any(item['command'] == 'delete' and item['branch'] == branches[losing]
                         and item['tagged'] and item['result'] == 'ok' for item in lab.operations),
             'loser tagged media session was not deleted', 38)
    assert not lab.operation('delete', branches[selected]), 'winner relay was reclaimed with loser'
    assert absent(branches[losing]), 'losing relay call survived scoped deletion'
    assert ng_query(relay_id(branches[selected])).get('result') == 'ok', 'winner relay missing after sibling deletion'
    lab.ports.pop(losing)
    control(losing, 'start-rtp')
    lab.phase(.2)
    losing_rx = lab.received_by[losing]
    losing_state = control(losing)
    before = (lab.received_by[selected], control(selected)['received'])
    lab.wait(lambda: control(losing)['sent'] >= losing_state['sent'] + 20, 'loser did not exercise its deleted port')
    lab.wait(lambda: lab.received_by[selected] > before[0] + 10 and control(selected)['received'] > before[1] + 10,
             'winner PCMU stopped after loser session deletion')
    assert lab.received_by[losing] == losing_rx and control(losing)['received'] == losing_state['received'], 'deleted loser still carried real RTP'
    assert lab.observed_ports[selected] == {early[selected]['port']}, 'surviving media migrated to another relay port'
    print(f'PASS {scenario} loser CANCEL487/scoped delete, winner continuing PCMU, deleted loser silent', flush=True)
    lab.sip.sendto(request('BYE', call, f'z9hG4bK-reliable-bye-{nonce}', early[selected]['to'],
                           early[selected]['target'], early[selected]['route'], cseq=3), KSIP)
    lab.wait(lambda: 'BYE' in control(selected)['events'] and any(text.startswith('SIP/2.0 200 ')
             and field(text, 'Call-ID') == call[0] and field(text, 'To') == early[selected]['to']
             and field(text, 'From') == f'<sip:caller@sip.lab.invalid>;tag={call[1]}'
             and field(text, 'CSeq') == '3 BYE' for text in lab.responses), 'winner BYE3/200 missing')
    lab.teardown(branches['a'], branches['b'], set(branches.values()))
    assert len(lab.operations) == 8, 'duplicate or stray native NG effects were observed'
    for name in ('a', 'b'):
        state = control(name)
        assert state['reliable']['prack_count'] == 1 and state['reliable']['invalid_pracks'] == 0, 'late duplicate or malformed PRACK reached peer'
        assert state['events'].count('BYE') == (1 if name == selected else 0), 'BYE selected wrong early dialog'
    assert all(absent(branch) for branch in branches.values()), 'relay state leaked after final teardown'
    print(f'PASS {scenario} winner ACK1/BYE3, exact per-branch NG lifecycle and both real relay sessions absent', flush=True)
