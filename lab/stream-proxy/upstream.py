import socket
import json
import select
import time

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('172.29.87.11', 5060))
pending = {}
dialogs = {}
scheduled = {}
IDLE_BYE_DELAY = 6.0

def marker(kind, call, **fields):
    event = dict(kind=kind, call_id=call, **fields)
    sock.sendto(b'KSIP-STREAM-EVENT ' + json.dumps(event, sort_keys=True).encode(), ('172.29.87.20', 9090))

def reverse_bye(call, target, routes):
    route_headers = ''.join(f'Route: {value}\r\n' for value in routes)
    reverse = (f'BYE sip:caller@172.29.87.20:5061 SIP/2.0\r\n'
               f'Via: SIP/2.0/UDP 172.29.87.11:5060;branch=z9hG4bK-reverse-{call}\r\n'
               'From: <sip:100@sip.lab.invalid>;tag=uas\r\n'
               'To: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
               f'Call-ID: {call}\r\nCSeq: 2 BYE\r\n'
               f'{route_headers}'
               'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
    sock.sendto(reverse, target)

def respond(text, peer, code, reason, extra=''):
    headers = text.split('\r\n')
    keep = [line for line in headers[1:] if line.lower().startswith(('via:', 'from:', 'to:', 'call-id:', 'cseq:'))]
    keep = [line + ';tag=uas' if line.lower().startswith('to:') and ';tag=' not in line.lower() else line for line in keep]
    if 200 <= code < 300 and text.startswith('INVITE '):
        keep.extend(line for line in headers[1:] if line.lower().startswith('record-route:'))
    sock.sendto((f'SIP/2.0 {code} {reason}\r\n' + '\r\n'.join(keep) + '\r\n' + extra + 'Content-Length: 0\r\n\r\n').encode(), peer)

while True:
    now = time.monotonic()
    for call, (deadline, ack_at, target, routes) in list(scheduled.items()):
        if now >= deadline:
            del scheduled[call]
            reverse_bye(call, target, routes)
            marker('idle_bye_sent', call, ack_to_bye_seconds=time.monotonic() - ack_at,
                   branch=f'z9hG4bK-reverse-{call}')
    timeout = max(0, min(item[0] for item in scheduled.values()) - time.monotonic()) if scheduled else None
    if not select.select([sock], [], [], timeout)[0]:
        continue
    packet, peer = sock.recvfrom(65535)
    text = packet.decode('ascii')
    sock.sendto(packet, ('172.29.87.20', 9090))
    call = next((line.split(':', 1)[1].strip() for line in text.split('\r\n') if line.lower().startswith('call-id:')), '')
    if text.startswith('INVITE '):
        if call.startswith('unavailable-'):
            respond(text, peer, 503, 'Service Unavailable',
                    'Retry-After: 120\r\nX-Downstream-Marker: disposable-503\r\n')
        elif call.startswith('cancel-'):
            pending[call] = (text, peer)
            respond(text, peer, 180, 'Ringing')
        elif call.startswith('dialog-'):
            routes = [value.strip() for line in text.split('\r\n')[1:]
                      if line.lower().startswith('record-route:')
                      for value in line.split(':', 1)[1].split(',')]
            assert routes, ('successful INVITE has no Record-Route', call)
            dialogs[call] = (peer, routes)
            respond(text, peer, 200, 'OK', 'Contact: <sip:100@asterisk-a.invalid>\r\n')
        else:
            respond(text, peer, 486, 'Busy Here')
    elif text.startswith('CANCEL ') and call in pending:
        respond(text, peer, 200, 'OK')
        original, original_peer = pending.pop(call)
        respond(original, original_peer, 487, 'Request Terminated')
    elif text.startswith('ACK ') and call in dialogs:
        assert not any(line.lower().startswith('route:') for line in text.split('\r\n')[1:]), text
        target, routes = dialogs.pop(call)
        if call.startswith('dialog-idle-'):
            ack_at = time.monotonic()
            scheduled[call] = (ack_at + IDLE_BYE_DELAY, ack_at, target, routes)
            marker('idle_ack_received', call, bye_delay_seconds=IDLE_BYE_DELAY)
        else:
            reverse_bye(call, target, routes)
