import re, socket, sys, time, uuid
wanted = sys.argv[1]
source = ('172.29.94.20', 5061)
server = ('172.29.94.10', 5060)

def header(text, name):
    match = re.search(r'(?im)^' + re.escape(name) + r'\s*:\s*([^\r\n]+)', text)
    return match.group(1).strip() if match else None

def request(call, branch, method='INVITE', to='<sip:100@sip.lab.invalid>', extra=''):
    return (f'{method} sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {source[0]}:{source[1]};branch={branch}\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag=caller\r\nTo: {to}\r\nCall-ID: {call}\r\nCSeq: 1 {method}\r\n'
            f'Contact: <sip:caller@{source[0]}:{source[1]}>\r\n{extra}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()

def control(command):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as admin:
        admin.settimeout(2)
        admin.connect('/control/operator/dispatcher.sock')
        admin.sendall((command + '\n').encode())
        assert admin.recv(32) == b'OK\n', command

def drain_test(sock):
    control('drain b')
    token = uuid.uuid4().hex; call = token + '@lab.invalid'; branch = 'z9hG4bK-' + token
    initial = request(call, branch, extra='X-Hold: yes\r\n')
    sock.sendto(initial, server)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        data, peer = sock.recvfrom(8192); msg = data.decode('ascii')
        if peer == server and header(msg, 'Call-ID') == call and msg.startswith('SIP/2.0 180 '):
            assert header(msg, 'X-Backend') == 'a'
            break
    else:
        raise AssertionError('held transaction did not reach A')
    control('resume b')
    control('drain a')
    sock.sendto(initial, server)  # a retransmission must remain associated with the old transaction
    switched = False; held_final = False; next_attempt = 0; attempts = {}; active = None; active_deadline = 0
    deadline = time.monotonic() + 14
    while time.monotonic() < deadline and not (switched and held_final):
        now = time.monotonic()
        if active is not None and now >= active_deadline:
            raise AssertionError('INVITE outcome unknown; refusing a new call')
        if not switched and active is None and now >= next_attempt:
            token = uuid.uuid4().hex; new_call = token + '@lab.invalid'; new_branch = 'z9hG4bK-' + token
            attempts[new_call] = new_branch
            sock.sendto(request(new_call, new_branch), server)
            active = new_call; active_deadline = now + 3
            next_attempt = now + .35
        sock.settimeout(.2)
        try: data, peer = sock.recvfrom(8192)
        except TimeoutError: continue
        if peer != server: continue
        msg = data.decode('ascii'); received = header(msg, 'Call-ID'); status = int(msg.split(' ', 2)[1])
        if received == call and status >= 200:
            assert status == 486 and header(msg, 'X-Backend') == 'a' and switched
            sock.sendto(request(call, branch, 'ACK', header(msg, 'To')), server)
            held_final = True
        elif received in attempts and status >= 200:
            sock.sendto(request(received, attempts[received], 'ACK', header(msg, 'To')), server)
            if received == active: active = None
            if status == 486:
                assert header(msg, 'X-Backend') == 'b'
                switched = True
            else:
                assert status == 503
    assert switched and held_final, 'drain did not preserve the in-flight transaction'
    control('resume a')
    print('PASS drain A, select B, finish pinned A transaction, resume A', flush=True)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(source)
    if wanted == 'drain':
        drain_test(sock)
        sys.exit(0)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        token = uuid.uuid4().hex; call = token + '@lab.invalid'; branch = 'z9hG4bK-' + token
        sock.sendto(request(call, branch), server)
        until = time.monotonic() + 3
        got_final = False
        while time.monotonic() < until:
            sock.settimeout(max(.01, until - time.monotonic()))
            try: data, peer = sock.recvfrom(8192)
            except TimeoutError: break
            msg = data.decode('ascii')
            if peer != server or header(msg, 'Call-ID') != call: continue
            status = int(msg.split(' ', 2)[1])
            if status < 200: continue
            got_final = True
            to = header(msg, 'To')
            if to: sock.sendto(request(call, branch, 'ACK', to), server)
            target = header(msg, 'X-Backend')
            print(f'received final {status}, backend={target}', flush=True)
            if status == 503 and wanted == 'none':
                print('PASS no healthy backend', flush=True); sys.exit(0)
            if status == 486 and target == wanted:
                print('PASS selected', target, flush=True); sys.exit(0)
            break
        if not got_final:
            raise AssertionError('INVITE outcome unknown; refusing a new call')
        time.sleep(.2)
raise SystemExit('timed out waiting for selected backend ' + wanted)
