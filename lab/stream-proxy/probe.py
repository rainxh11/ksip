import socket
import ssl
import time
import uuid
import errno

SOURCE = ('172.29.87.20', 5061)
events = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
events.bind(('172.29.87.20', 9090))
events.settimeout(5)

def connect(target, tls=False, source=SOURCE):
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw.bind(source)
    raw.settimeout(5)
    raw.connect(target)
    if tls:
        context = ssl.create_default_context(cafile='/certs/ca.crt')
        context.load_cert_chain('/certs/client.crt', '/certs/client.key')
        return context.wrap_socket(raw, server_hostname='ksip.lab.invalid')
    return raw

def request(transport, call):
    return (f'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
            f'Via: SIP/2.0/{transport} 172.29.87.20:5061;branch=z9hG4bK-{call}\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            'To: <sip:100@sip.lab.invalid>\r\n'
            f'Call-ID: {call}\r\nCSeq: 1 INVITE\r\n'
            'Contact: <sip:caller@172.29.87.20:5061>\r\n'
            'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()

def read_message(sock, buf):
    while b'\r\n\r\n' not in buf:
        part = sock.recv(65535)
        assert part, 'connection closed before response'
        buf += part
    head, buf = buf.split(b'\r\n\r\n', 1)
    assert b'Content-Length: 0' in head
    return head, buf

def exercise(target, tls):
    call = uuid.uuid4().hex
    with connect(target, tls) as client:
        client.sendall(request('TLS' if tls else 'TCP', call))
        seen, buf = [], b''
        while not any(msg.startswith(b'SIP/2.0 486 ') for msg in seen):
            try:
                msg, buf = read_message(client, buf)
            except Exception:
                print('responses before failure:', [item.split(b'\r\n', 1)[0] for item in seen], flush=True)
                raise
            seen.append(msg)
        assert any(msg.startswith(b'SIP/2.0 100 ') for msg in seen), seen
        assert b'SIP/2.0/' + (b'TLS' if tls else b'TCP') in seen[-1], seen[-1]
        forwarded, peer = events.recvfrom(65535)
        assert peer == ('172.29.87.11', 5060)
        assert forwarded.startswith(b'INVITE sip:100@asterisk-a.invalid '), forwarded
        assert b'Via: SIP/2.0/UDP ' in forwarded, forwarded
        ack, _ = events.recvfrom(65535)
        assert ack.startswith(b'ACK '), ack
        print('PASS', 'mutual TLS' if tls else 'TCP', 'INVITE 100/486 and downstream ACK', flush=True)

        call = 'unavailable-' + uuid.uuid4().hex
        transport = 'TLS' if tls else 'TCP'
        invite = request(transport, call)
        client.sendall(invite)
        while True:
            msg, buf = read_message(client, buf)
            if not msg.startswith(b'SIP/2.0 100 '):
                break
        assert msg.startswith(b'SIP/2.0 500 Server Internal Error'), msg
        assert f'Via: SIP/2.0/{transport} 172.29.87.20:5061;branch=z9hG4bK-{call}'.encode() in msg, msg
        assert b'To: <sip:100@sip.lab.invalid>;tag=uas' in msg, msg
        assert b'retry-after:' not in msg.lower() and b'disposable-503' not in msg.lower(), msg
        forwarded, peer = events.recvfrom(65535)
        assert peer == ('172.29.87.11', 5060) and forwarded.startswith(b'INVITE '), forwarded
        downstream_ack, peer = events.recvfrom(65535)
        assert peer == ('172.29.87.11', 5060) and downstream_ack.startswith(b'ACK '), downstream_ack
        via = next(line for line in forwarded.split(b'\r\n') if line.lower().startswith(b'via:'))
        assert via in downstream_ack, downstream_ack
        assert f'Call-ID: {call}'.encode() in downstream_ack, downstream_ack
        assert b'CSeq: 1 ACK' in downstream_ack and b';tag=uas' in downstream_ack, downstream_ack
        assert not buf, buf
        client.settimeout(.8)  # Longer than T1: reliable transports must not retransmit the final.
        try:
            unexpected = client.recv(65535)
        except socket.timeout:
            pass
        else:
            raise AssertionError(f'unexpected data or close before ACK: {unexpected!r}')
        finally:
            client.settimeout(5)
        ack = (invite.replace(b'INVITE sip:', b'ACK sip:', 1)
               .replace(b'CSeq: 1 INVITE', b'CSeq: 1 ACK')
               .replace(b'To: <sip:100@sip.lab.invalid>\r\n', b'To: <sip:100@sip.lab.invalid>;tag=uas\r\n'))
        client.sendall(ack)
        print('PASS', 'mutual TLS' if tls else 'TCP', 'upstream 503 translated to local 500', flush=True)

        call = 'cancel-' + uuid.uuid4().hex
        invite = request('TLS' if tls else 'TCP', call)
        client.sendall(invite)
        while True:
            msg, buf = read_message(client, buf)
            if msg.startswith(b'SIP/2.0 180 '):
                break
        forwarded, _ = events.recvfrom(65535)
        assert forwarded.startswith(b'INVITE '), forwarded
        cancel = invite.replace(b'INVITE sip:', b'CANCEL sip:', 1).replace(b'CSeq: 1 INVITE', b'CSeq: 1 CANCEL')
        client.sendall(cancel)
        received = []
        while not any(x.startswith(b'SIP/2.0 487 ') for x in received):
            msg, buf = read_message(client, buf)
            received.append(msg)
        assert any(x.startswith(b'SIP/2.0 200 ') and b'CSeq: 1 CANCEL' in x for x in received), received
        assert events.recvfrom(65535)[0].startswith(b'CANCEL ')
        assert events.recvfrom(65535)[0].startswith(b'ACK ')
        print('PASS', 'mutual TLS' if tls else 'TCP', 'CANCEL and native ACK', flush=True)

        call = 'dialog-' + uuid.uuid4().hex
        client.sendall(request('TLS' if tls else 'TCP', call))
        while True:
            msg, buf = read_message(client, buf)
            if msg.startswith(b'SIP/2.0 200 '):
                break
        assert events.recvfrom(65535)[0].startswith(b'INVITE ')
        transport = 'TLS' if tls else 'TCP'
        ack = (f'ACK sip:100@asterisk-a.invalid SIP/2.0\r\n'
               f'Via: SIP/2.0/{transport} 172.29.87.20:5061;branch=z9hG4bK-ack-{call}\r\n'
               'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
               'To: <sip:100@sip.lab.invalid>;tag=uas\r\n'
               f'Call-ID: {call}\r\nCSeq: 1 ACK\r\nRoute: <sip:{target[0]}:5060;lr>\r\n'
               'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
        client.sendall(ack)
        assert events.recvfrom(65535)[0].startswith(b'ACK ')
        bye, buf = read_message(client, buf)
        assert bye.startswith(b'BYE '), bye
        assert b'Via: SIP/2.0/' + transport.encode() in bye, bye
        fields = [line for line in bye.split(b'\r\n')[1:] if line.lower().startswith((b'via:', b'from:', b'to:', b'call-id:', b'cseq:'))]
        client.sendall(b'SIP/2.0 200 OK\r\n' + b'\r\n'.join(fields) + b'\r\nContent-Length: 0\r\n\r\n')
        response, _ = events.recvfrom(65535)
        assert response.startswith(b'SIP/2.0 200 '), response
        print('PASS', 'mutual TLS' if tls else 'TCP', '200/ACK and reverse BYE/200', flush=True)
    # A replacement connection with the same tuple cannot inherit the closed flow.
    try:
        replacement = connect(target, tls)
    except OSError as error:
        assert error.errno in (errno.EADDRINUSE, errno.EADDRNOTAVAIL), error
        print('PASS', 'mutual TLS' if tls else 'TCP', 'OS prevents tuple reuse', flush=True)
    else:
        with replacement:
            replacement.sendall(request('TLS' if tls else 'TCP', uuid.uuid4().hex))
            assert replacement.recv(1) == b'', 'closed flow was replaced while native state remains'
            print('PASS', 'mutual TLS' if tls else 'TCP', 'closed-flow lease', flush=True)

    with connect(target, tls, ('172.29.87.20', 5062)) as denied:
        denied.sendall(request('TLS' if tls else 'TCP', uuid.uuid4().hex))
        assert denied.recv(1) == b'', 'unauthorized source received a response'
        print('PASS', 'mutual TLS' if tls else 'TCP', 'unauthorized relay denied', flush=True)

for target in [('172.29.87.10', 5060), ('172.29.87.12', 5061)]:
    deadline = time.monotonic() + 30
    while True:
        try:
            with socket.create_connection(target, timeout=.2):
                break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)
exercise(('172.29.87.10', 5060), False)
exercise(('172.29.87.12', 5061), True)
