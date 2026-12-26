"""Fixed single-dialog SIP UAS with controlled finals and real PCMU RTP."""
import json
import os
import re
import select
import socket
import struct
import time

IP = os.environ['PEER_IP']
NAME = os.environ['PEER_NAME']
KSIP = ('172.29.98.10', 5060)
CALLER = '172.29.98.20'
RELAY = '172.29.98.13'


def fields(text, name):
    return re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', text)


def field(text, name):
    found = fields(text, name)
    if len(found) != 1:
        raise ValueError('ambiguous header')
    return found[0].strip()


def relay_port(sdp):
    address = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', sdp)
    media = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)', sdp)
    if not address or address.group(1) != RELAY or not media:
        raise ValueError('offer bypasses relay or is not PCMU')
    port = int(media.group(1))
    if not 30000 <= port <= 30100:
        raise ValueError('relay port outside configured range')
    return port


def response(request, code, body='', rseq=None):
    reason = {180: 'Ringing', 183: 'Session Progress', 200: 'OK', 487: 'Request Terminated'}[code]
    lines = [f'SIP/2.0 {code} {reason}']
    for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq'):
        values = fields(request, name)
        if not values:
            raise ValueError('missing header')
        for value in values:
            if name == 'To' and ';tag=' not in value:
                value += f';tag=fork-{NAME}'
            lines.append(f'{name}: {value}')
    if code in (180, 183, 200) and field(request, 'CSeq').endswith(' INVITE'):
        lines.extend(f'Record-Route: {value}' for value in fields(request, 'Record-Route'))
        lines.append(f'Contact: <sip:111@{IP}:5060>')
    if body:
        lines.append('Content-Type: application/sdp')
    if rseq is not None:
        if code != 183 or not field(request, 'CSeq').endswith(' INVITE') or not 0 < rseq < 2 ** 31:
            raise ValueError('invalid reliable provisional response')
        lines.extend(('Require: 100rel', f'RSeq: {rseq}'))
    lines.append(f'Content-Length: {len(body.encode())}')
    return ('\r\n'.join(lines) + '\r\n\r\n' + body).encode()


def via_branch(text):
    values = fields(text, 'Via')
    if not values:
        raise ValueError('missing Via')
    via = values[0].split(',', 1)[0].strip()
    matches = re.findall(r'(?i)(?:^|;)branch=([^;\s,]+)', via)
    if len(matches) != 1 or not matches[0].startswith('z9hG4bK'):
        raise ValueError('invalid Via branch')
    return via, matches[0]


def validate_prack(text, invite, rseq, previous=None):
    """Accept one bodyless PRACK transaction for this exact early dialog."""
    head, body = text.split('\r\n\r\n', 1)
    if head.split('\r\n', 1)[0] != f'PRACK sip:111@{IP}:5060 SIP/2.0':
        raise ValueError('PRACK target is not this peer')
    if body or field(head, 'Content-Length') != '0' or fields(head, 'Content-Type'):
        raise ValueError('PRACK must be bodyless')
    if fields(head, 'Route'):
        raise ValueError('proxy Route leaked to peer')
    if field(head, 'Call-ID') != field(invite, 'Call-ID') or field(head, 'From') != field(invite, 'From'):
        raise ValueError('PRACK dialog identity changed')
    expected_to = field(invite, 'To')
    if ';tag=' not in expected_to:
        expected_to += f';tag=fork-{NAME}'
    if field(head, 'To') != expected_to or field(head, 'CSeq') != '2 PRACK':
        raise ValueError('PRACK tag or CSeq changed')
    invite_sequence = re.fullmatch(r'([0-9]+) INVITE', field(invite, 'CSeq'))
    if not invite_sequence or field(head, 'RAck') != f'{rseq} {invite_sequence.group(1)} INVITE':
        raise ValueError('PRACK does not acknowledge this reliable provisional')
    via, branch = via_branch(head)
    if via.split(';', 1)[0] != f'SIP/2.0/UDP {KSIP[0]}:{KSIP[1]}' or branch == via_branch(invite)[1]:
        raise ValueError('PRACK transport or transaction branch changed')
    if previous is not None and text != previous:
        raise ValueError('same PRACK CSeq changed transaction or contents')
    return branch


class ReliableProgress:
    def __init__(self, invite, body):
        required = [token.strip().lower() for value in fields(invite, 'Require') for token in value.split(',')]
        if '100rel' not in required:
            raise ValueError('reliable provisional not requested')
        self.invite = invite
        self.packet = response(invite, 183, body, rseq=17)
        self.accepted = None
        self.reply = None
        self.state = {'rseq': 17, 'prack_ok': False, 'prack_branch': None,
                      'prack_count': 0, 'invalid_pracks': 0}

    def prack(self, text, terminated=False):
        try:
            if terminated or self.state['prack_count'] >= 128:
                raise ValueError('PRACK after termination or packet bound')
            branch = validate_prack(text, self.invite, self.state['rseq'], self.accepted)
        except ValueError:
            self.state['invalid_pracks'] += 1
            raise
        self.state.update(prack_ok=True, prack_branch=branch, prack_count=self.state['prack_count'] + 1)
        if self.accepted is None:
            self.accepted = text
            self.reply = response(text, 200)
        return self.reply

    def require_answer(self, terminated=False):
        if terminated or not self.state['prack_ok']:
            raise ValueError('reliable final before valid PRACK or after termination')


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp, socket.socket() as control:
        sip.bind((IP, 5060))
        rtp.bind((IP, 12000))
        control.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        control.bind((IP, 9000))
        control.listen(4)
        invite = None
        call_id = None
        branch = None
        reliable = None
        terminated = False
        offered = None
        events = []
        timeline = []
        packets = 0
        sequence = 0
        sending = False
        next_packet = time.monotonic()
        print('READY fixed direct endpoint', flush=True)
        while True:
            now = time.monotonic()
            if sending and offered and now >= next_packet:
                value = 0x91 if NAME == 'a' else 0x92
                packet = struct.pack('!BBHII', 0x80, 0, sequence & 65535, sequence * 160, 0xabcde100 + ord(NAME)) + bytes([value]) * 160
                rtp.sendto(packet, (RELAY, offered))
                sequence += 1
                next_packet = now + .02
            ready, _, _ = select.select([sip, rtp, control], [], [], .01)
            if sip in ready:
                data, remote = sip.recvfrom(16385)
                if remote != KSIP or len(data) > 16384:
                    continue
                try:
                    text = data.decode('ascii')
                    method = text.split(' ', 1)[0]
                    current = field(text, 'Call-ID')
                    if method == 'INVITE' and invite is None:
                        offered = relay_port(text.split('\r\n\r\n', 1)[1])
                        via = fields(text, 'Via')[0]
                        match = re.search(r'(?i)\bbranch=([^;\s,]+)', via)
                        if not match:
                            continue
                        branch = match.group(1)
                        invite, call_id = text, current
                        events.append('INVITE')
                        timeline.append({'event': 'INVITE', 'at': time.monotonic()})
                    elif current == call_id and method == 'PRACK' and reliable is not None:
                        try:
                            reply = reliable.prack(text, terminated)
                            events.append('PRACK')
                            timeline.append({'event': 'PRACK', 'at': time.monotonic(), 'to': field(text, 'To'),
                                             'rack': field(text, 'RAck'), 'cseq': field(text, 'CSeq'),
                                             'branch': reliable.state['prack_branch'], 'body': ''})
                            sip.sendto(reply, KSIP)
                            timeline.append({'event': 'sent-200-PRACK', 'at': time.monotonic()})
                        except ValueError:
                            events.append('BAD_PRACK')
                    elif current == call_id and method in ('ACK', 'CANCEL', 'BYE'):
                        current_via = fields(text, 'Via')[0]
                        matched = re.search(r'(?i)\bbranch=([^;\s,]+)', current_via)
                        if method == 'CANCEL' and (not matched or matched.group(1) != branch):
                            events.append('BAD_CANCEL_BRANCH')
                        events.append(method)
                        timeline.append({'event': method, 'at': time.monotonic(), 'to': field(text, 'To')})
                        if method in ('CANCEL', 'BYE'):
                            terminated = True
                            sip.sendto(response(text, 200), KSIP)
                except (ValueError, UnicodeError, IndexError):
                    continue
            if rtp in ready:
                data, remote = rtp.recvfrom(4096)
                if remote[0] == RELAY and 30000 <= remote[1] <= 30100 and len(data) >= 172 and data[0] >> 6 == 2 and data[1] & 127 == 0 and data[-160:] == bytes([0x93]) * 160:
                    packets += 1
            if control in ready:
                conn, remote = control.accept()
                with conn:
                    if remote[0] != CALLER:
                        continue
                    try:
                        conn.settimeout(1)
                        command = json.loads(conn.makefile('rb').readline(1024))
                        action = command.get('action')
                        if action == 'status':
                            result = {'ok': True, 'events': events, 'timeline': timeline, 'branch': branch, 'port': offered, 'received': packets, 'sent': sequence,
                                      'reliable': reliable.state if reliable is not None else None}
                        elif action == 'start-rtp' and invite:
                            sending = True
                            result = {'ok': True}
                        elif action in ('180', '183', 'reliable-early', '200', '487') and invite:
                            if action == '487' and 'CANCEL' not in events:
                                raise ValueError('487 before CANCEL')
                            if action == '200' and reliable is not None:
                                reliable.require_answer(terminated)
                            if action == 'reliable-early' and terminated:
                                raise ValueError('reliable provisional after termination')
                            sdp = ''
                            if action in ('183', 'reliable-early', '200'):
                                sdp = (f'v=0\r\no=uas 1 1 IN IP4 {IP}\r\ns=lab\r\nc=IN IP4 {IP}\r\nt=0 0\r\n'
                                       'm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
                                sending = True
                            if command.get('at') is not None:
                                delay = command['at'] - time.monotonic()
                                if action not in ('200', 'reliable-early') or not 0 < delay < .5:
                                    raise ValueError('invalid scheduled response')
                                time.sleep(delay)
                            if action == 'reliable-early':
                                if reliable is None:
                                    reliable = ReliableProgress(invite, sdp)
                                packet = reliable.packet
                            else:
                                packet = response(invite, int(action), sdp)
                            sip.sendto(packet, KSIP)
                            timeline.append({'event': 'sent-' + ('183' if action == 'reliable-early' else action),
                                             'at': time.monotonic(), 'reliable': action == 'reliable-early'})
                            result = {'ok': True}
                        else:
                            raise ValueError('invalid action')
                        conn.sendall((json.dumps(result) + '\n').encode())
                    except (ValueError, OSError, UnicodeError):
                        conn.sendall(b'{"ok":false}\n')


if __name__ == '__main__':
    main()
