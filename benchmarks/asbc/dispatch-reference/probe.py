"""Small synthetic UDP client and Kamailio operator for the isolated lab."""
import pathlib, re, socket, subprocess, time, uuid
P = pathlib.Path('/tmp/dispatch-reference')
P.mkdir(exist_ok=True)
PROXY = ('172.29.96.10', 5060)
SOURCE = ('172.29.96.10', 5061)
IPS = {'a': '172.29.96.11', 'b': '172.29.96.12'}

def cmd(*args):
    return subprocess.check_output(['kamcmd', *args], text=True, timeout=5)

def state(member, value):
    cmd('dispatcher.set_state', value, '1', 'sip:' + IPS[member] + ':5060')

def handoff(name):
    (P / (name + '.request')).touch()
    deadline = time.monotonic() + 90
    while not (P / (name + '.done')).exists():
        if time.monotonic() > deadline: raise TimeoutError(name)
        time.sleep(.1)

def header(msg, name):
    m = re.search(r'(?im)^' + re.escape(name) + r':\s*([^\r\n]+)', msg)
    return m.group(1).strip() if m else ''

def receive(sock, call, method):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try: data, peer = sock.recvfrom(65535)
        except TimeoutError: break
        msg = data.decode('ascii')
        if peer == PROXY and header(msg, 'Call-ID') == call and header(msg, 'CSeq').endswith(' ' + method):
            code = int(msg.split(' ', 2)[1])
            if code >= 200: return code, msg
    raise AssertionError('no final response for ' + method)

def establish(sock, member=None, extra='', user='caller', domain='sip.lab.invalid', expected=200, target='100'):
    token = uuid.uuid4().hex
    call = token + '@lab.invalid'
    branch = 'z9hG4bK-' + token
    sdp = 'v=0\r\no=reference 1 1 IN IP4 172.29.96.10\r\ns=lab\r\nc=IN IP4 172.29.96.10\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n'
    msg = (f'INVITE sip:{target}@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\nFrom: <sip:{user}@{domain}>;tag={token}\r\nTo: <sip:{target}@sip.lab.invalid>\r\nCall-ID: {call}\r\nCSeq: 1 INVITE\r\nContact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\nMax-Forwards: 70\r\n{extra}Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}')
    sock.sendto(msg.encode(), PROXY)
    code, response = receive(sock, call, 'INVITE')
    assert code == expected, f'INVITE expected {expected}, got {code}'
    if expected != 200:
        print(f'PASS INVITE rejected {code}', flush=True)
        return
    body = response.split('\r\n\r\n', 1)[1]
    assert re.search(r'(?m)^c=IN IP4 ' + re.escape(IPS[member]) + r'\r?$', body), 'unexpected SDP endpoint'
    contact = re.search(r'<(sip:[^>]+)>', header(response, 'Contact'))
    routes = re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', response)
    assert contact and routes, 'missing contact or route set'
    uri = contact.group(1)
    common = f'From: {header(response, "From")}\r\nTo: {header(response, "To")}\r\nCall-ID: {call}\r\n' + ''.join('Route: ' + x.strip() + '\r\n' for x in reversed(routes)) + 'Max-Forwards: 70\r\n'
    sock.sendto((f'ACK {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-ack-{token};rport\r\n{common}CSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n').encode(), PROXY)
    print(f'PASS {member} INVITE 200 and ACK; SDP endpoint {IPS[member]}', flush=True)
    return call, uri, common, token

def bye(sock, dialog):
    call, uri, common, token = dialog
    sock.sendto((f'BYE {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch=z9hG4bK-bye-{token};rport\r\n{common}CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n').encode(), PROXY)
    code, _ = receive(sock, call, 'BYE')
    assert code == 200, f'BYE {code}'
    print('PASS dialog BYE 200', flush=True)

def wait_flag(member, expected):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        listing = cmd('dispatcher.list')
        entry = next((x for x in listing.split('DEST:') if IPS[member] in x), '')
        m = re.search(r'FLAGS:\s*([^\s]+)', entry)
        if m and (('I' in m.group(1)) == expected): return
        time.sleep(.5)
    raise AssertionError('health state did not converge: ' + listing)

try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(SOURCE)
        state('b', 'i'); state('a', 'a')
        first = establish(sock, 'a')
        state('a', 'i'); state('b', 'a')
        second = establish(sock, 'b')
        state('a', 'a')
        bye(sock, establish(sock, 'a'))
        marker = f'X-Consultation-Of: {second[0]}\r\n'
        bye(sock, establish(sock, 'b', extra=marker))
        establish(sock, extra='X-Consultation-Of: missing@lab.invalid\r\n', expected=481)
        establish(sock, extra=marker, user='other', expected=481)
        establish(sock, extra=marker, domain='other.invalid', expected=481)
        establish(sock, extra=marker + marker, expected=400)
        establish(sock, extra='X-Consultation-Of: bad value\r\n', expected=400)
        establish(sock, extra='X-Consultation-Of: \r\n', expected=400)
        establish(sock, extra=marker, target='101', expected=403)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as untrusted:
            untrusted.bind((SOURCE[0], 5062))
            establish(untrusted, extra=marker, expected=403)
        state('b', 'i')
        establish(sock, extra=marker, expected=503)
        state('b', 'a')
        bye(sock, first); bye(sock, second)
        establish(sock, extra=marker, expected=481)
        state('a', 'a'); state('b', 'i')
        bye(sock, establish(sock, 'a'))
        state('b', 'a')
        handoff('stop')
        wait_flag('a', True)
        bye(sock, establish(sock, 'b'))
        handoff('start')
        wait_flag('a', False)
        state('b', 'i')
        bye(sock, establish(sock, 'a'))
    (P / 'success').touch()
except BaseException as exc:
    (P / 'failure').write_text(repr(exc))
    raise
