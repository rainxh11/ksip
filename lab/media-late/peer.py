"""Fixed single-dialog SIP UAS with delayed offer and real PCMU RTP."""
import json
import os
import re
import select
import socket
import struct
import time

IP = os.environ['PEER_IP']
NAME = os.environ['PEER_NAME']
KSIP = ('172.29.97.10', 5060)
CALLER = '172.29.97.20'
RELAY = '172.29.97.13'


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


def response(request, code, body=''):
    reason = {180: 'Ringing', 200: 'OK', 487: 'Request Terminated'}[code]
    lines = [f'SIP/2.0 {code} {reason}']
    for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq'):
        values = fields(request, name)
        if not values:
            raise ValueError('missing header')
        for value in values:
            if name == 'To' and ';tag=' not in value:
                value += f';tag=fork-{NAME}'
            lines.append(f'{name}: {value}')
    if code in (180, 200) and field(request, 'CSeq').endswith(' INVITE'):
        lines.extend(f'Record-Route: {value}' for value in fields(request, 'Record-Route'))
        lines.append(f'Contact: <sip:100@{IP}:5060>')
    if body:
        lines.append('Content-Type: application/sdp')
    lines.append(f'Content-Length: {len(body.encode())}')
    return ('\r\n'.join(lines) + '\r\n\r\n' + body).encode()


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

                        if text.split('\r\n\r\n', 1)[1] or field(text, 'Content-Length') != '0':
                            events.append('BAD_INVITE_SDP')
                            continue
                        via = fields(text, 'Via')[0]
                        match = re.search(r'(?i)\bbranch=([^;\s,]+)', via)
                        if not match:
                            continue
                        branch = match.group(1)
                        invite, call_id = text, current
                        events.append('INVITE')
                        timeline.append({'event': 'INVITE', 'at': time.monotonic()})
                    elif current == call_id and method in ('ACK', 'CANCEL', 'BYE'):
                        current_via = fields(text, 'Via')[0]
                        matched = re.search(r'(?i)\bbranch=([^;\s,]+)', current_via)
                        if method == 'CANCEL' and (not matched or matched.group(1) != branch):
                            events.append('BAD_CANCEL_BRANCH')
                        events.append(method)
                        if method == 'ACK':
                            body = text.split('\r\n\r\n', 1)[1]
                            offered = relay_port(body)
                            timeline.append({'event': 'ACK_SDP', 'body': body})
                        timeline.append({'event': method, 'at': time.monotonic(), 'to': field(text, 'To')})
                        if method in ('CANCEL', 'BYE'):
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
                            result = {'ok': True, 'events': events, 'timeline': timeline, 'branch': branch, 'port': offered, 'received': packets, 'sent': sequence}
                        elif action == 'start-rtp' and invite:
                            sending = True
                            result = {'ok': True}
                        elif action in ('180', '200', '487') and invite:
                            if action == '487' and 'CANCEL' not in events:
                                raise ValueError('487 before CANCEL')
                            sdp = ''
                            if action == '200':
                                sdp = (f'v=0\r\no=uas 1 1 IN IP4 {IP}\r\ns=lab\r\nc=IN IP4 {IP}\r\nt=0 0\r\n'
                                       'm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
                                sending = True
                            if command.get('at') is not None:
                                delay = command['at'] - time.monotonic()
                                if action != '200' or not 0 < delay < .5:
                                    raise ValueError('invalid scheduled response')
                                time.sleep(delay)
                            sip.sendto(response(invite, int(action), sdp), KSIP)
                            timeline.append({'event': 'sent-' + action, 'at': time.monotonic()})
                            result = {'ok': True}
                        else:
                            raise ValueError('invalid action')
                        conn.sendall((json.dumps(result) + '\n').encode())
                    except (ValueError, OSError, UnicodeError):
                        conn.sendall(b'{"ok":false}\n')


if __name__ == '__main__':
    main()
