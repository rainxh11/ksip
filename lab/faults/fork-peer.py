"""Controlled synthetic UDP endpoint. The probe explicitly releases finals."""
import json
import os
import re
import select
import socket
import time
from pathlib import Path

IP = os.environ['PEER_IP']
NAME = os.environ['PEER_NAME']
OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
events = []
invites = {}
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((IP, 5060))
control = socket.socket()
control.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
control.bind((IP, 9000))
control.listen(8)


def values(packet, name):
    return re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)


def respond(packet, code, reason, tag=None, contact=False, unavailable_headers=False, redirect_headers=False):
    lines = [f'SIP/2.0 {code} {reason}']
    for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq'):
        found = values(packet, name)
        assert found, f'missing {name}'
        for value in found:
            if name == 'To' and tag and not re.search(r'(?i);tag=', value):
                value += f';tag={tag}'
            lines.append(f'{name}: {value}')
    if code == 401:
        lines.append('WWW-Authenticate: Digest realm="fork-a", nonce="first"')
    elif code == 407:
        lines.append('Proxy-Authenticate: Digest realm="fork-b", nonce="second"')
    if unavailable_headers:
        assert code == 503
        lines.extend(('Retry-After: 60', f'X-Branch-Only: fork-{NAME}'))
    if redirect_headers:
        assert code == 302 and NAME == 'a'
        lines.extend(('Contact: <sip:112@172.29.84.12:5060>', 'X-Redirect-Marker: redirect-only-secret-marker'))
    if contact:
        lines.extend(f'Record-Route: {v}' for v in values(packet, 'Record-Route'))
        user = re.match(r'INVITE sip:([^@]+)@', packet).group(1)
        lines.append(f'Contact: <sip:{user}@{IP}:5060>')
    lines.append('Content-Length: 0')
    data = ('\r\n'.join(lines) + '\r\n\r\n').encode()
    udp.sendto(data, ('172.29.84.10', 5060))
    events.append({'at': time.time(), 'direction': 'out', 'packet': data.decode()})


def save():
    (OUT / f'peer-{NAME}.json').write_text(json.dumps(events, indent=2), encoding='utf-8')


while True:
    ready, _, _ = select.select([udp, control], [], [], 1)
    for sock in ready:
        if sock is udp:
            data, peer = udp.recvfrom(65535)
            packet = data.decode('ascii')
            event = {'at': time.time(), 'direction': 'in', 'source': list(peer), 'packet': packet}
            events.append(event)
            ids = values(packet, 'Call-ID')
            if ids:
                callid = ids[0].strip()
                if packet.startswith('INVITE '):
                    invites.setdefault(callid, packet)
                elif packet.startswith(('CANCEL ', 'BYE ')):
                    respond(packet, 200, 'OK')
            save()
        else:
            conn, _ = control.accept()
            with conn:
                conn.settimeout(4)
                request = json.loads(conn.makefile('rb').readline(65536))
                result = {'ok': True}
                if request.get('action') == 'events':
                    callid = request.get('callid', '')
                    result['events'] = [e for e in events if callid in e['packet']]
                elif request.get('action') == 'respond':
                    callid = request['callid']
                    if callid not in invites:
                        result = {'ok': False, 'error': 'INVITE not seen'}
                    else:
                        code = int(request['code'])
                        reason = {180: 'Ringing', 200: 'OK', 302: 'Moved Temporarily', 401: 'Unauthorized',
                                  403: 'Forbidden', 404: 'Not Found', 407: 'Proxy Authentication Required',
                                  486: 'Busy Here', 487: 'Request Terminated', 503: 'Service Unavailable'}[code]
                        respond(invites[callid], code, reason, f'fork-{NAME}', code in (180, 200),
                                request.get('unavailable_headers', False), request.get('redirect_headers', False))
                        save()
                elif request.get('action') != 'status':
                    result = {'ok': False, 'error': 'unknown action'}
                conn.sendall((json.dumps(result) + '\n').encode())
