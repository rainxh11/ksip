import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('172.29.87.11', 5060))
pending = {}
dialogs = {}

def respond(text, peer, code, reason, extra=''):
    headers = text.split('\r\n')
    keep = [line for line in headers[1:] if line.lower().startswith(('via:', 'from:', 'to:', 'call-id:', 'cseq:'))]
    keep = [line + ';tag=uas' if line.lower().startswith('to:') and ';tag=' not in line.lower() else line for line in keep]
    sock.sendto((f'SIP/2.0 {code} {reason}\r\n' + '\r\n'.join(keep) + '\r\n' + extra + 'Content-Length: 0\r\n\r\n').encode(), peer)

while True:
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
            dialogs[call] = peer
            respond(text, peer, 200, 'OK', 'Contact: <sip:100@asterisk-a.invalid>\r\n')
        else:
            respond(text, peer, 486, 'Busy Here')
    elif text.startswith('CANCEL ') and call in pending:
        respond(text, peer, 200, 'OK')
        original, original_peer = pending.pop(call)
        respond(original, original_peer, 487, 'Request Terminated')
    elif text.startswith('ACK ') and call in dialogs:
        target = dialogs.pop(call)
        reverse = (f'BYE sip:caller@172.29.87.20:5061 SIP/2.0\r\n'
                   f'Via: SIP/2.0/UDP 172.29.87.11:5060;branch=z9hG4bK-reverse-{call}\r\n'
                   'From: <sip:100@sip.lab.invalid>;tag=uas\r\n'
                   'To: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
                   f'Call-ID: {call}\r\nCSeq: 2 BYE\r\n'
                   f'Route: <sip:{target[0]}:{target[1]};lr>\r\n'
                   'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
        sock.sendto(reverse, target)
