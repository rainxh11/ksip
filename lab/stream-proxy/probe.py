import socket
import ssl
import time
import uuid
import errno
import json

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

def read_message(sock, buf, deadline=None):
    deadline = time.monotonic() + 5 if deadline is None else deadline
    previous_timeout = sock.gettimeout()
    try:
        while b'\r\n\r\n' not in buf:
            remaining = deadline - time.monotonic()
            assert remaining > 0, 'stream message deadline expired'
            sock.settimeout(remaining)
            part = sock.recv(65535)
            assert part, 'connection closed before response'
            buf += part
            assert len(buf) <= 65535, 'unbounded stream message'
    finally:
        sock.settimeout(previous_timeout)
    head, buf = buf.split(b'\r\n\r\n', 1)
    assert b'Content-Length: 0' in head
    return head, buf

def headers(message, name):
    prefix = name.lower().encode() + b':'
    return [line.split(b':', 1)[1].strip() for line in message.split(b'\r\n')[1:]
            if line.lower().startswith(prefix)]

def header(message, name):
    values = headers(message, name)
    assert len(values) == 1, (name, values)
    return values[0]

def learned_routes(forwarded, final, target, tls):
    expected = [f'<sip:{target[0]}:5060;transport=udp;lr>'.encode(),
                (f'<sips:{target[0]}:5061;transport=tcp;lr>' if tls else
                 f'<sip:{target[0]}:5060;transport=tcp;lr>').encode()]
    received = [value.strip() for line in headers(forwarded, 'record-route')
                for value in line.split(b',')]
    assert received == expected, ('forwarded INVITE Record-Route', received, expected)
    echoed = [value.strip() for line in headers(final, 'record-route')
              for value in line.split(b',')]
    assert echoed == received, ('200 Record-Route changed', echoed, received)
    assert not headers(forwarded, 'route'), forwarded
    return b''.join(b'Route: ' + value + b'\r\n' for value in reversed(echoed)).decode('ascii')

def correlated(message, call, cseq):
    assert header(message, 'call-id') == call.encode(), message
    assert header(message, 'cseq') == cseq.encode(), message

def top_via_branch(message):
    line = next(line for line in message.split(b'\r\n')[1:] if line.lower().startswith(b'via:'))
    via = line.split(b':', 1)[1].split(b',', 1)[0].strip()
    assert via.startswith(b'SIP/2.0/UDP '), via
    branches = [part.split(b'=', 1)[1] for part in via.split(b';')[1:]
                if part.lower().startswith(b'branch=')]
    assert len(branches) == 1, via
    return branches[0]

def event_for(call, cseq, start):
    packet, peer = events.recvfrom(65535)
    assert peer == ('172.29.87.11', 5060), peer
    assert packet.startswith(start), packet
    correlated(packet, call, cseq)
    return packet

def marker_for(call, kind):
    packet, peer = events.recvfrom(4096)
    assert peer == ('172.29.87.11', 5060), peer
    prefix = b'KSIP-STREAM-EVENT '
    assert packet.startswith(prefix), packet
    value = json.loads(packet[len(prefix):])
    assert value['call_id'] == call and value['kind'] == kind, value
    return value

def invite_final(client, buf, call, status):
    deadline = time.monotonic() + 5
    for _ in range(8):
        remaining = deadline - time.monotonic()
        assert remaining > 0, 'INVITE response deadline expired'
        client.settimeout(remaining)
        msg, buf = read_message(client, buf, deadline)
        correlated(msg, call, '1 INVITE')
        if msg.startswith(status):
            client.settimeout(5)
            return msg, buf
        assert msg.startswith(b'SIP/2.0 100 '), msg
    raise AssertionError('too many INVITE responses')

def quiet_connection(client, buf, seconds=5.25):
    assert not buf, ('unexpected buffered data before quiet interval', buf)
    started = time.monotonic()
    client.settimeout(seconds)
    try:
        unexpected = client.recv(65535)
    except socket.timeout:
        elapsed = time.monotonic() - started
        assert elapsed >= seconds and elapsed > 5, elapsed
        return elapsed
    else:
        raise AssertionError(f'unexpected data or closed connection during quiet interval: {unexpected!r}')
    finally:
        client.settimeout(5)

def idle_dialog(client, buf, target, tls):
    transport = 'TLS' if tls else 'TCP'
    call = 'dialog-idle-' + uuid.uuid4().hex
    flow = (client.getsockname(), client.getpeername())
    client.sendall(request(transport, call))
    final, buf = invite_final(client, buf, call, b'SIP/2.0 200 ')
    assert header(final, 'to') == b'<sip:100@sip.lab.invalid>;tag=uas', final
    forwarded = event_for(call, '1 INVITE', b'INVITE sip:100@asterisk-a.invalid ')
    assert b'Via: SIP/2.0/UDP ' in forwarded, forwarded
    routes = learned_routes(forwarded, final, target, tls)
    ack = (f'ACK sip:100@asterisk-a.invalid SIP/2.0\r\n'
           f'Via: SIP/2.0/{transport} 172.29.87.20:5061;branch=z9hG4bK-ack-{call}\r\n'
           'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
           'To: <sip:100@sip.lab.invalid>;tag=uas\r\n'
           f'Call-ID: {call}\r\nCSeq: 1 ACK\r\n{routes}'
           'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
    client.sendall(ack)
    downstream_ack = event_for(call, '1 ACK', b'ACK sip:100@asterisk-a.invalid ')
    assert not headers(downstream_ack, 'route'), downstream_ack
    acknowledged = marker_for(call, 'idle_ack_received')
    assert acknowledged['bye_delay_seconds'] == 6.0, acknowledged
    quiet_seconds = quiet_connection(client, buf)
    bye, buf = read_message(client, buf)
    assert bye.startswith(b'BYE sip:caller@172.29.87.20:5061 '), bye
    correlated(bye, call, '2 BYE')
    assert b'Via: SIP/2.0/' + transport.encode() in bye, bye
    assert f'branch=z9hG4bK-reverse-{call}'.encode() in bye, bye
    assert header(bye, 'from') == b'<sip:100@sip.lab.invalid>;tag=uas', bye
    assert header(bye, 'to') == b'<sip:caller@sip.lab.invalid>;tag=caller', bye
    assert not headers(bye, 'route'), bye
    assert (client.getsockname(), client.getpeername()) == flow, 'dialog changed connection'
    sent = marker_for(call, 'idle_bye_sent')
    assert 5 < sent['ack_to_bye_seconds'] < 15, sent
    assert sent['branch'] == f'z9hG4bK-reverse-{call}', sent
    fields = [line for line in bye.split(b'\r\n')[1:]
              if line.lower().startswith((b'via:', b'from:', b'to:', b'call-id:', b'cseq:'))]
    client.sendall(b'SIP/2.0 200 OK\r\n' + b'\r\n'.join(fields) + b'\r\nContent-Length: 0\r\n\r\n')
    response = event_for(call, '2 BYE', b'SIP/2.0 200 ')
    assert f'branch=z9hG4bK-reverse-{call}'.encode() in response, response
    assert header(response, 'from') == header(bye, 'from'), response
    assert header(response, 'to') == header(bye, 'to'), response
    assert not headers(response, 'route'), response
    print('PASS', 'mutual TLS' if tls else 'TCP', 'idle dialog reverse BYE/200',
          json.dumps(dict(call_id=call, quiet_seconds=round(quiet_seconds, 6),
                          ack_to_bye_seconds=round(sent['ack_to_bye_seconds'], 6),
                          source=flow[0], destination=flow[1], same_connection=True), sort_keys=True), flush=True)
    return buf

def idle_ringing(client, buf, tls):
    transport = 'TLS' if tls else 'TCP'
    call = 'cancel-idle-' + uuid.uuid4().hex
    invite = request(transport, call)
    client.sendall(invite)
    ringing, buf = invite_final(client, buf, call, b'SIP/2.0 180 ')
    assert header(ringing, 'to') == b'<sip:100@sip.lab.invalid>;tag=uas', ringing
    forwarded = event_for(call, '1 INVITE', b'INVITE sip:100@asterisk-a.invalid ')
    quiet_seconds = quiet_connection(client, buf)
    cancel = invite.replace(b'INVITE sip:', b'CANCEL sip:', 1).replace(b'CSeq: 1 INVITE', b'CSeq: 1 CANCEL')
    client.sendall(cancel)
    received = set()
    deadline = time.monotonic() + 5
    for _ in range(4):
        remaining = deadline - time.monotonic()
        assert remaining > 0, 'CANCEL response deadline expired'
        client.settimeout(remaining)
        msg, buf = read_message(client, buf, deadline)
        assert header(msg, 'call-id') == call.encode(), msg
        if msg.startswith(b'SIP/2.0 200 '):
            correlated(msg, call, '1 CANCEL')
            received.add('cancel')
        else:
            assert msg.startswith(b'SIP/2.0 487 '), msg
            correlated(msg, call, '1 INVITE')
            received.add('invite')
        if received == {'cancel', 'invite'}:
            break
    assert received == {'cancel', 'invite'}, received
    client.settimeout(5)
    downstream_cancel = event_for(call, '1 CANCEL', b'CANCEL ')
    downstream_ack = event_for(call, '1 ACK', b'ACK ')
    branch = top_via_branch(forwarded)
    assert top_via_branch(downstream_cancel) == branch, downstream_cancel
    assert top_via_branch(downstream_ack) == branch, downstream_ack
    print('PASS', 'mutual TLS' if tls else 'TCP', 'idle ringing CANCEL/200/487 and native ACK',
          json.dumps(dict(call_id=call, quiet_seconds=round(quiet_seconds, 6)), sort_keys=True), flush=True)
    return buf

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
        flow = (client.getsockname(), client.getpeername())
        client.sendall(request('TLS' if tls else 'TCP', call))
        while True:
            msg, buf = read_message(client, buf)
            if msg.startswith(b'SIP/2.0 200 '):
                break
        forwarded = event_for(call, '1 INVITE', b'INVITE sip:100@asterisk-a.invalid ')
        routes = learned_routes(forwarded, msg, target, tls)
        transport = 'TLS' if tls else 'TCP'
        ack = (f'ACK sip:100@asterisk-a.invalid SIP/2.0\r\n'
               f'Via: SIP/2.0/{transport} 172.29.87.20:5061;branch=z9hG4bK-ack-{call}\r\n'
               'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
               'To: <sip:100@sip.lab.invalid>;tag=uas\r\n'
               f'Call-ID: {call}\r\nCSeq: 1 ACK\r\n{routes}'
               'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
        client.sendall(ack)
        downstream_ack = event_for(call, '1 ACK', b'ACK sip:100@asterisk-a.invalid ')
        assert not headers(downstream_ack, 'route'), downstream_ack
        bye, buf = read_message(client, buf)
        assert bye.startswith(b'BYE sip:caller@172.29.87.20:5061 '), bye
        correlated(bye, call, '2 BYE')
        assert b'Via: SIP/2.0/' + transport.encode() in bye, bye
        assert f'branch=z9hG4bK-reverse-{call}'.encode() in bye, bye
        assert header(bye, 'from') == b'<sip:100@sip.lab.invalid>;tag=uas', bye
        assert header(bye, 'to') == b'<sip:caller@sip.lab.invalid>;tag=caller', bye
        assert not headers(bye, 'route'), bye
        assert (client.getsockname(), client.getpeername()) == flow, 'dialog changed connection'
        fields = [line for line in bye.split(b'\r\n')[1:] if line.lower().startswith((b'via:', b'from:', b'to:', b'call-id:', b'cseq:'))]
        client.sendall(b'SIP/2.0 200 OK\r\n' + b'\r\n'.join(fields) + b'\r\nContent-Length: 0\r\n\r\n')
        response = event_for(call, '2 BYE', b'SIP/2.0 200 ')
        assert f'branch=z9hG4bK-reverse-{call}'.encode() in response, response
        assert header(response, 'from') == header(bye, 'from'), response
        assert header(response, 'to') == header(bye, 'to'), response
        assert not headers(response, 'route'), response
        print('PASS', 'mutual TLS' if tls else 'TCP', '200/ACK and reverse BYE/200', flush=True)
        buf = idle_dialog(client, buf, target, tls)
        buf = idle_ringing(client, buf, tls)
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
