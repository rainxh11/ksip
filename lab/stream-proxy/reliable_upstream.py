import socket
import ssl
import sys
import time

both = sys.argv[1] == 'both'
tls = sys.argv[1] != 'tcp'
transport = 'TLS' if tls else 'TCP'
address = ({'bad': ('172.29.87.18', 5061), 'both': ('172.29.87.21', 5061)}.get(sys.argv[1], ('172.29.87.14', 5061))) if tls else ('172.29.87.13', 5060)
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(address)
listener.listen(4)
events = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
if tls:
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain('/certs/server.pem', '/certs/server.key')
    context.load_verify_locations('/certs/ca.pem')
    context.verify_mode = ssl.CERT_REQUIRED

def response(text, code, reason, extra=''):
    keep = [line for line in text.split('\r\n')[1:] if line.lower().startswith(('via:', 'from:', 'to:', 'call-id:', 'cseq:'))]
    keep = [line + ';tag=uas' if line.lower().startswith('to:') and ';tag=' not in line.lower() else line for line in keep]
    return (f'SIP/2.0 {code} {reason}\r\n' + '\r\n'.join(keep) + '\r\n' + extra + 'Content-Length: 0\r\n\r\n').encode()

def values(text, name):
    return [value.strip() for line in text.split('\r\n')[1:]
            if line.lower().startswith(name.lower() + ':')
            for value in line.split(':', 1)[1].split(',')]

def dialog_identity(text, call, cseq, reverse=False):
    assert values(text, 'Call-ID') == [call], text
    assert values(text, 'CSeq') == [cseq], text
    caller = '<sip:caller@sip.lab.invalid>;tag=caller'
    callee = '<sip:100@sip.lab.invalid>;tag=uas'
    assert values(text, 'From') == [callee if reverse else caller], text
    assert values(text, 'To') == [caller if reverse else callee], text
    assert not values(text, 'Route'), text

def partial_response(conn, call):
    # Never finish the SIP frame or close it to manufacture a successful timeout.
    # Continue writing well inside five seconds while observing the peer's EOF.
    conn.sendall(b'SIP/2.0 180 Ringing\r\nX-Partial: ')
    started = time.monotonic()
    events.sendto(f'PARTIAL_STARTED {call}'.encode(), ('172.29.87.20', 9090))
    next_write, trickles = started + .4, 0
    conn.settimeout(.05)
    closed = False
    while time.monotonic() - started < 8:
        try:
            packet = conn.recv(65535)
            if not packet:
                closed = True
                break
            events.sendto(b'PARTIAL_UNEXPECTED ' + call.encode() + b' ' + packet, ('172.29.87.20', 9090))
        except TimeoutError:
            pass
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError, ConnectionResetError):
            closed = True
            break
        if time.monotonic() >= next_write:
            try:
                conn.sendall(b'x')
            except (OSError, ssl.SSLError):
                # A failed write alone is not a timeout observation. Read the
                # remote close on the next iteration before reporting success.
                continue
            trickles += 1
            next_write += .4
    elapsed = time.monotonic() - started
    outcome = 'PARTIAL_CLOSED' if closed else 'PARTIAL_TIMEOUT'
    events.sendto(f'{outcome} {call} {elapsed:.6f} {trickles}'.encode(), ('172.29.87.20', 9090))

while True:
    raw, peer = listener.accept()
    try:
        conn = context.wrap_socket(raw, server_side=True) if tls else raw
    except ssl.SSLError:
        events.sendto(b'TLS_REJECTED', ('172.29.87.20', 9090))
        raw.close()
        continue
    if both:
        assert conn.getpeercert(), 'missing verified outbound TLS client certificate'
        assert peer[0] == '172.29.87.19', peer
    verified_pending = both
    pending, dialogs, bye_pending, buf = {}, {}, {}, b''
    with conn:
        while True:
            while b'\r\n\r\n' not in buf:
                try:
                    chunk = conn.recv(65535)
                except (OSError, ssl.SSLError):
                    chunk = b''
                if not chunk:
                    break
                buf += chunk
            if b'\r\n\r\n' not in buf:
                break
            head, buf = buf.split(b'\r\n\r\n', 1)
            packet = head + b'\r\n\r\n'
            text = packet.decode('ascii')
            if verified_pending:
                # The outbound connection may be established before the probe
                # binds its UDP socket; its first request is the ready barrier.
                events.sendto(f'TLS_VERIFIED {peer[0]}:{peer[1]} {address[0]}:{address[1]}'.encode(), ('172.29.87.20', 9090))
                verified_pending = False
            events.sendto(packet, ('172.29.87.20', 9090))
            call = next((line.split(':', 1)[1].strip() for line in text.split('\r\n') if line.lower().startswith('call-id:')), '')
            if text.startswith('INVITE '):
                routes = values(text, 'Record-Route')
                expected = ([f'<sips:{peer[0]}:5061;transport=tcp;lr>'] if both else
                            [f'<{"sips" if tls else "sip"}:{peer[0]}:5060;transport=tcp;lr>',
                             f'<sip:{peer[0]}:5060;transport=udp;lr>'])
                assert routes == expected, (routes, expected, text)
                if both and call.startswith('partial-'):
                    partial_response(conn, call)
                    break
                if call.startswith('drop-'):
                    break
                if call.startswith('close-'):
                    conn.sendall(response(text, 486, 'Busy Here'))
                    break
                if call.startswith('cancel-'):
                    pending[call] = text
                    conn.sendall(response(text, 180, 'Ringing'))
                elif call.startswith('dialog-'):
                    dialogs[call] = routes
                    record_routes = ''.join(f'Record-Route: {route}\r\n' for route in routes)
                    conn.sendall(response(text, 200, 'OK', record_routes + 'Contact: <sip:100@asterisk-a.invalid>\r\n'))
                else:
                    conn.sendall(response(text, 486, 'Busy Here'))
            elif text.startswith('CANCEL ') and call in pending:
                conn.sendall(response(text, 200, 'OK'))
                conn.sendall(response(pending.pop(call), 487, 'Request Terminated'))
            elif text.startswith('ACK ') and call in dialogs:
                routes = dialogs.pop(call)
                dialog_identity(text, call, '1 ACK')
                assert text.startswith('ACK sip:100@asterisk-a.invalid SIP/2.0\r\n'), text
                route_headers = ''.join(f'Route: {route}\r\n' for route in routes)
                bye = (f'BYE sip:caller@172.29.87.20:5061 SIP/2.0\r\n'
                       f'Via: SIP/2.0/{transport} {address[0]}:{address[1]};branch=z9hG4bK-reverse-{call}\r\n'
                       'From: <sip:100@sip.lab.invalid>;tag=uas\r\n'
                       'To: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
                       f'Call-ID: {call}\r\nCSeq: 2 BYE\r\n'
                       f'{route_headers}'
                       'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
                bye_pending[call] = True
                conn.sendall(bye)
            elif text.startswith('SIP/2.0 ') and call in bye_pending:
                bye_pending.pop(call)
                assert text.startswith('SIP/2.0 200 '), text
                dialog_identity(text, call, '2 BYE', reverse=True)
