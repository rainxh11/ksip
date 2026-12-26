import re, socket, sys, time, uuid
wanted = sys.argv[1]
source = ('172.29.94.20', 5061)
server = ('172.29.94.10', 5060)

def header(text, name):
    match = re.search(r'(?im)^' + re.escape(name) + r'\s*:\s*([^\r\n]+)', text)
    return match.group(1).strip() if match else None

def request(call, branch, method='INVITE', to='<sip:100@sip.lab.invalid>'):
    return (f'{method} sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {source[0]}:{source[1]};branch={branch}\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag=caller\r\nTo: {to}\r\nCall-ID: {call}\r\nCSeq: 1 {method}\r\n'
            f'Contact: <sip:caller@{source[0]}:{source[1]}>\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(source)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        token = uuid.uuid4().hex; call = token + '@lab.invalid'; branch = 'z9hG4bK-' + token
        sock.sendto(request(call, branch), server)
        until = time.monotonic() + 1
        while time.monotonic() < until:
            sock.settimeout(max(.01, until - time.monotonic()))
            try: data, peer = sock.recvfrom(8192)
            except TimeoutError: break
            msg = data.decode('ascii')
            if peer != server or header(msg, 'Call-ID') != call: continue
            status = int(msg.split(' ', 2)[1])
            if status < 200: continue
            to = header(msg, 'To')
            if to: sock.sendto(request(call, branch, 'ACK', to), server)
            target = header(msg, 'X-Backend')
            print(f'received final {status}, backend={target}', flush=True)
            if status == 503 and wanted == 'none':
                print('PASS no healthy backend', flush=True); sys.exit(0)
            if status == 486 and target == wanted:
                print('PASS selected', target, flush=True); sys.exit(0)
            break
        time.sleep(.2)
raise SystemExit('timed out waiting for selected backend ' + wanted)
