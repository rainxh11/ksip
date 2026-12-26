import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('172.29.87.11', 5060))
pending = {}

def respond(text, peer, code, reason):
    headers = text.split('\r\n')
    keep = [line for line in headers[1:] if line.lower().startswith(('via:', 'from:', 'to:', 'call-id:', 'cseq:'))]
    keep = [line + ';tag=uas' if line.lower().startswith('to:') and ';tag=' not in line.lower() else line for line in keep]
    sock.sendto((f'SIP/2.0 {code} {reason}\r\n' + '\r\n'.join(keep) + '\r\nContent-Length: 0\r\n\r\n').encode(), peer)

while True:
    packet, peer = sock.recvfrom(65535)
    text = packet.decode('ascii')
    sock.sendto(packet, ('172.29.87.20', 9090))
    call = next((line.split(':', 1)[1].strip() for line in text.split('\r\n') if line.lower().startswith('call-id:')), '')
    if text.startswith('INVITE '):
        if call.startswith('cancel-'):
            pending[call] = (text, peer)
            respond(text, peer, 180, 'Ringing')
        else:
            respond(text, peer, 486, 'Busy Here')
    elif text.startswith('CANCEL ') and call in pending:
        respond(text, peer, 200, 'OK')
        original, original_peer = pending.pop(call)
        respond(original, original_peer, 487, 'Request Terminated')
