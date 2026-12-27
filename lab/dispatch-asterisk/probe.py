"""Synthetic SIP clients verify confirmed Asterisk dialogs and operator drain."""
import re, socket, sys, time, uuid
SOURCE = ('172.29.95.20', 5061)
KSIP = ('172.29.95.10', 5060)
IPS = {'a': '172.29.95.11', 'b': '172.29.95.12'}

def header(message, name):
    match = re.search(r'(?im)^' + re.escape(name) + r'\s*:\s*([^\r\n]+)', message)
    return match.group(1).strip() if match else None

def control(command):
    deadline = time.monotonic() + 10
    while True:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(2); sock.connect('/control/operator/dispatcher.sock')
                sock.sendall((command + '\n').encode())
                assert sock.recv(32) == b'OK\n', command
                return
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() >= deadline: raise
            time.sleep(.1)

def invite_wire(call, branch, caller='caller@sip.lab.invalid', extra_headers=()):
    sdp = ('v=0\r\no=ksip 1 1 IN IP4 172.29.95.20\r\ns=lab\r\n'
           'c=IN IP4 172.29.95.20\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\n'
           'a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
    return (f'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: <sip:{caller}>;tag={branch}\r\n'
            'To: <sip:100@sip.lab.invalid>\r\n'
            f'Call-ID: {call}\r\nCSeq: 1 INVITE\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'Max-Forwards: 70\r\n' + ''.join(f'X-Consultation-Of: {value}\r\n' for value in extra_headers) +
            f'Content-Type: application/sdp\r\nContent-Length: {len(sdp.encode())}\r\n\r\n{sdp}').encode()

def receive(sock, call, method, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try: data, peer = sock.recvfrom(65535)
        except TimeoutError: break
        if peer != KSIP: continue
        message = data.decode('ascii')
        if header(message, 'Call-ID') != call or not (header(message, 'CSeq') or '').endswith(' ' + method): continue
        status = int(message.split(' ', 2)[1])
        if status >= 200: return status, message
    return None, None

def ack_failed(sock, call, branch, message, caller='caller@sip.lab.invalid'):
    to = header(message, 'To')
    if not to: return
    request = (f'ACK sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
               f'From: <sip:{caller}>;tag={branch}\r\nTo: {to}\r\nCall-ID: {call}\r\nCSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
    sock.sendto(request.encode(), KSIP)

def establish(sock, member, original=None):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        token = uuid.uuid4().hex; call = token + '@lab.invalid'; branch = 'z9hG4bK-' + token
        sock.sendto(invite_wire(call, branch, extra_headers=(original,) if original else ()), KSIP)
        status, response = receive(sock, call, 'INVITE', 3)
        if status is None:
            raise AssertionError('INVITE outcome unknown; refusing a new call')
        if status != 200:
            ack_failed(sock, call, branch, response)
            if status == 503 and original is None: time.sleep(.2); continue
            raise AssertionError(f'INVITE failed {status}')
        body = response.split('\r\n\r\n', 1)[1]
        ip = re.search(r'(?m)^c=IN IP4 ([^\r\n ]+)', body)
        assert ip and ip.group(1) == IPS[member], f'unexpected Asterisk endpoint in SDP: {body}'
        contact = re.search(r'<(sip:[^>]+)>', header(response, 'Contact') or '')
        assert contact
        routes = re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', response)
        assert routes, 'missing Record-Route'
        route_headers = ''.join(f'Route: {value.strip()}\r\n' for value in reversed(routes))
        dialog = f'From: {header(response, "From")}\r\nTo: {header(response, "To")}\r\nCall-ID: {call}\r\n{route_headers}Max-Forwards: 70\r\n'
        uri = contact.group(1)
        ack = (f'ACK {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-ack-{token};rport\r\n'
               f'{dialog}CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n')
        sock.sendto(ack.encode(), KSIP)
        print(f'PASS {member} INVITE 200 and ACK; SDP {ip.group(1)}', flush=True)
        return (call, uri, dialog, token)
    raise AssertionError(f'no confirmed dialog to {member}')

def rejected(sock, expected, originals, caller='caller@sip.lab.invalid', target='100'):
    token = uuid.uuid4().hex; call = token + '@lab.invalid'; branch = 'z9hG4bK-' + token
    request = invite_wire(call, branch, caller, originals)
    if target != '100':
        request = request.replace(b'sip:100@', f'sip:{target}@'.encode())
    sock.sendto(request, KSIP)
    status, response = receive(sock, call, 'INVITE', 10)
    assert status == expected, f'expected {expected}, got {status} for {originals}'
    ack_failed(sock, call, branch, response, caller)
    print(f'PASS consultation rejected {expected}', flush=True)

def bye(sock, dialog):
    call, uri, common, token = dialog
    request = (f'BYE {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-bye-{token};rport\r\n'
               f'{common}CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n')
    sock.sendto(request.encode(), KSIP)
    status, _ = receive(sock, call, 'BYE', 10)
    assert status == 200, f'BYE failed: {status}'
    print('PASS pinned dialog BYE 200', flush=True)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(SOURCE)
    mode = sys.argv[1]
    if mode == 'drain':
        control('drain b'); control('resume a')
        a = establish(sock, 'a')
        control('resume b'); control('drain a')
        b = establish(sock, 'b')
        bye(sock, a)  # established A dialog remains routed there after drain
        bye(sock, b)
        control('resume a'); control('drain b')
        recovered = establish(sock, 'a'); bye(sock, recovered)
        control('resume b')
        print('PASS confirmed A/B dialogs, drain and recovery', flush=True)
    elif mode == 'consultation':
        control('resume b'); control('drain a')
        b = establish(sock, 'b')
        control('resume a'); control('drain b')
        a = establish(sock, 'a')
        control('resume b')
        # Both originals remain established while both members are available.
        consult_b = establish(sock, 'b', b[0]); bye(sock, consult_b)
        consult_a = establish(sock, 'a', a[0]); bye(sock, consult_a)
        rejected(sock, 481, ('missing-' + uuid.uuid4().hex + '@lab.invalid',))
        rejected(sock, 481, (b[0],), caller='other@sip.lab.invalid')
        rejected(sock, 481, (b[0],), caller='caller@other.lab.invalid')
        rejected(sock, 400, (b[0], b[0]))
        rejected(sock, 400, ('bad value',))
        rejected(sock, 400, ('',))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
            stranger.bind((SOURCE[0], 5062))
            token = uuid.uuid4().hex
            request = invite_wire(token + '@lab.invalid', 'z9hG4bK-' + token, extra_headers=(b[0],))
            stranger.sendto(request.replace(b':5061', b':5062'), KSIP)
            stranger.settimeout(.75)
            try:
                stranger.recvfrom(65535)
            except TimeoutError:
                print('PASS untrusted consultation silent', flush=True)
            else:
                raise AssertionError('unexpected response to an untrusted consultation')
        rejected(sock, 403, (b[0],), target='101')
        control('drain b')
        rejected(sock, 503, (b[0],))
        control('resume b')
        bye(sock, b)
        rejected(sock, 481, (b[0],))
        bye(sock, a)
        print('PASS consultation affinity, rejection and header stripping', flush=True)
    elif mode in ('a', 'b'):
        dialog = establish(sock, mode); bye(sock, dialog)
    else:
        raise SystemExit('unknown mode')
