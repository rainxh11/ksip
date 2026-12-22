"""Single persistent SIP client spanning service suspension and activation."""
import re
import os
import socket
import time
from pathlib import Path
OUT = Path('/artifacts'); SERVER = ('172.29.90.10', 5060); SOURCE = ('172.29.90.20', 5061)
MODE = os.environ.get('LAB_MODE', 'baseline')
if MODE not in ('baseline', 'revoke'): raise ValueError('invalid mode')

def field(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    if not match: raise AssertionError('missing SIP field')
    return match.group(1).strip()

def request(method, call_id, branch, uri, to, seq=1, route=''):
    return (f'{method} {uri} SIP/2.0\r\nVia: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: <sip:caller@sip.lab.invalid>;tag=caller\r\nTo: {to}\r\nCall-ID: {call_id}\r\nCSeq: {seq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n{route}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode('ascii')

def receive(sock, call_id, method, expected, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        try: data, peer = sock.recvfrom(65535)
        except TimeoutError: break
        if peer != SERVER: raise AssertionError('unexpected peer')
        packet = data.decode('ascii')
        if field(packet, 'Call-ID') != call_id or field(packet, 'CSeq') != f'{1 if method != "BYE" else 2} {method}':
            continue
        match = re.match(r'SIP/2\.0 (\d{3}) ', packet)
        if not match: raise AssertionError('malformed SIP response')
        code = int(match.group(1))
        if code == expected: return packet
        if code >= 200: raise AssertionError(f'unexpected final status {code}')
    raise AssertionError(f'missing {expected} {method}')

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.bind(SOURCE)
    for _ in range(50):
        sock.sendto(request('OPTIONS', 'swap-health', 'z9hG4bK-health', 'sip:health@localhost', '<sip:health@localhost>'), SERVER)
        try: receive(sock, 'swap-health', 'OPTIONS', 200, .2); break
        except AssertionError: time.sleep(.05)
    else: raise AssertionError('server not ready')
    (OUT / 'probe-ready').write_text('ready\n', encoding='ascii')
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not (OUT / 'probe-go').exists():
        time.sleep(.005)
    if not (OUT / 'probe-go').exists(): raise AssertionError('probe start not authorized')
    uri = 'sip:100@sip.lab.invalid'; to = '<sip:100@sip.lab.invalid>'
    sock.sendto(request('INVITE', 'swap-active', 'z9hG4bK-active', uri, to), SERVER)
    receive(sock, 'swap-active', 'INVITE', 100, 2)
    response = receive(sock, 'swap-active', 'INVITE', 403 if MODE == 'revoke' else 200, 5)
    if not (OUT / 'generation-2').exists(): raise AssertionError('call completed before activation')
    if MODE == 'revoke':
        sock.sendto(request('ACK', 'swap-active', 'z9hG4bK-active', uri, field(response, 'To')), SERVER)
        sock.sendto(request('INVITE', 'swap-new', 'z9hG4bK-new', uri, to), SERVER)
        denied = receive(sock, 'swap-new', 'INVITE', 403, 5)
        sock.sendto(request('ACK', 'swap-new', 'z9hG4bK-new', uri, field(denied, 'To')), SERVER)
        deadline = time.monotonic() + 6
        while not (OUT / 'hold-ms').exists():
            if time.monotonic() >= deadline: raise AssertionError('service did not release held response')
            time.sleep(.01)
        time.sleep(1)
        (OUT / 'probe-done').write_text('done\n', encoding='ascii')
        print('PASS revoked old completion and new generation both 403', flush=True)
        return
    if not (OUT / 'service-release').exists(): raise AssertionError('call completed before release')
    final_to = field(response, 'To'); contact = field(response, 'Contact')
    if contact != '<sip:100@172.29.90.11:5060>': raise AssertionError('unexpected Contact')
    route = field(response, 'Record-Route')
    if route != '<sip:172.29.90.10:5060;lr>': raise AssertionError('unexpected Record-Route')
    route_header = f'Route: {route}\r\n'; target = contact[1:-1]
    sock.sendto(request('ACK', 'swap-active', 'z9hG4bK-ack', target, final_to, route=route_header), SERVER)
    sock.sendto(request('BYE', 'swap-active', 'z9hG4bK-bye', target, final_to, seq=2, route=route_header), SERVER)
    receive(sock, 'swap-active', 'BYE', 200, 5)
    sock.sendto(request('INVITE', 'swap-new', 'z9hG4bK-new', uri, to), SERVER)
    denied = receive(sock, 'swap-new', 'INVITE', 403, 5)
    sock.sendto(request('ACK', 'swap-new', 'z9hG4bK-new', uri, field(denied, 'To')), SERVER)
    (OUT / 'probe-done').write_text('done\n', encoding='ascii')
    print('PASS old completion relayed, ACK/BYE, new generation 403', flush=True)

if __name__ == '__main__': main()
