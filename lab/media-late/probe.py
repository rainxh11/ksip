"""One delayed-offer SIP call and observable RTPengine cleanup."""
import json
import os
import re
import secrets
import select
import socket
import struct
import time

KSIP = ('172.29.97.10', 5060)
SOURCE = ('172.29.97.20', 5061)
RELAY = ('172.29.97.13', 2223)
PEERS = {'a': '172.29.97.11', 'b': '172.29.97.12'}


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
    return branch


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

    def reply(self, code, method):
        for text in self.responses:
            if text.startswith(f'SIP/2.0 {code} ') and field(text, 'CSeq').endswith(' ' + method):
                return text
        return None


def main():
    lab = Lab()
    lab.wait(lambda: lab.tap_ready, 'NG observer not ready')
    deadline = time.monotonic() + 10
    while True:
        try:
            control('a')
            if ng_query('readiness.invalid').get('result') == 'error':
                break
        except OSError:
            pass
        assert time.monotonic() < deadline, 'relay or endpoint not ready'
        lab.step()

    nonce = secrets.token_hex(12)
    call = (f'late-{nonce}@lab.invalid', f'caller-{nonce}')
    uri = 'sip:111@sip.lab.invalid'
    lab.sip.sendto(request('INVITE', call, f'z9hG4bK-client-{nonce}',
                           '<sip:111@sip.lab.invalid>', uri), KSIP)
    lab.wait(lambda: 'INVITE' in control('a')['events'], 'bodyless INVITE missing', 12)
    assert 'BAD_INVITE_SDP' not in control('a')['events']
    assert not lab.operations, 'media operation occurred before offer'
    control('a', '200')
    lab.wait(lambda: lab.dialog_reply('a'), 'tagged 200 offer missing')
    final = lab.dialog_reply('a')
    assert field(final, 'Call-ID') == call[0]
    lab.port = media_port(final)
    lab.wait(lambda: any(o['command'] == 'offer' and o['result'] == 'ok' for o in lab.operations), 'relay offer missing')
    assert ng_query(call[0]).get('result') == 'ok', 'plain relay session missing'
    target = re.search(r'<(sip:[^>]+)>', field(final, 'Contact'))
    assert target and target.group(1) == 'sip:111@172.29.97.11:5060', 'wrong dialog contact'
    route = field(final, 'Record-Route')
    assert route == '<sip:172.29.97.10:5060;lr>', 'wrong dialog route'
    answer = ('v=0\r\no=caller 1 1 IN IP4 172.29.97.20\r\ns=lab\r\nc=IN IP4 172.29.97.20\r\nt=0 0\r\n'
              'm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
    ack = request('ACK', call, f'z9hG4bK-ack-{nonce}', field(final, 'To'),
                  target.group(1), f'Route: {route}\r\n', answer)
    lab.sip.sendto(ack, KSIP)
    lab.wait(lambda: control('a')['events'].count('ACK') >= 1, 'rewritten ACK missing')
    lab.wait(lambda: any(o['command'] == 'answer' and o['result'] == 'ok' for o in lab.operations), 'relay answer missing')
    lab.sip.sendto(ack, KSIP)
    lab.wait(lambda: control('a')['events'].count('ACK') >= 2, 'duplicate ACK replay missing')
    state = control('a')
    bodies = [e['body'] for e in state['timeline'] if e['event'] == 'ACK_SDP']
    assert len(bodies) == 2 and bodies[0] == bodies[1], 'ACK replay SDP differs'
    assert bodies[0] != answer, 'ACK answer was not rewritten'
    lab.wait(lambda: lab.winner >= 10 and control('a')['received'] >= 10, 'bidirectional PCMU missing')
    lab.sip.sendto(request('BYE', call, f'z9hG4bK-bye-{nonce}', field(final, 'To'),
                           target.group(1), f'Route: {route}\r\n', cseq=2), KSIP)
    lab.wait(lambda: lab.reply(200, 'BYE') and 'BYE' in control('a')['events'], 'BYE/200 missing')
    lab.wait(lambda: any(o['command'] == 'delete' and o['result'] == 'ok' for o in lab.operations), 'relay delete missing', 38)
    lab.wait(lambda: absent(call[0]), 'relay session survives BYE', 38)
    end = time.monotonic() + 1
    while time.monotonic() < end:
        lab.step()
    commands = [(o['command'], o['result']) for o in lab.operations]
    assert commands == [('offer', 'ok'), ('answer', 'ok'), ('delete', 'ok')], f'unexpected NG operations {commands}'
    print('PASS bodyless INVITE, 200 offer, repeated rewritten ACK, bidirectional PCMU and BYE cleanup', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, ValueError, KeyError, IndexError) as error:
        raise SystemExit(f'FAIL {error}') from None
