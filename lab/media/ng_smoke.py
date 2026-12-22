"""Isolated NG control smoke; no SIP or media acceptance is implied."""
import json
import socket
import sys
import time
from itertools import count

peer = ('172.29.92.12', 2223)
sdp_a = 'v=0\r\no=a 1 1 IN IP4 172.29.92.20\r\ns=lab\r\nc=IN IP4 172.29.92.20\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n'
sdp_b = sdp_a.replace('172.29.92.20', '172.29.92.11')
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.connect(peer)
    serial = count()
    def command(name, **fields):
        cookie = f'smoke-{name}-{next(serial)}'.encode()
        sock.sendall(cookie + b' ' + json.dumps({'command': name, **fields}, separators=(',', ':')).encode())
        reply = sock.recv(65535)
        prefix, body = reply.split(b' ', 1)
        assert prefix == cookie, 'NG cookie mismatch'
        return json.loads(body)
    assert command('ping')['result'] == 'pong'
    offer = command('offer', **{'call-id': 'ng-smoke@lab.invalid', 'from-tag': 'smoke-a', 'sdp': sdp_a})
    assert offer['result'] == 'ok' and '172.29.92.12' in offer['sdp']
    answer = command('answer', **{'call-id': 'ng-smoke@lab.invalid', 'from-tag': 'smoke-a', 'to-tag': 'smoke-b', 'sdp': sdp_b})
    assert answer['result'] == 'ok' and '172.29.92.12' in answer['sdp']
    if '--inspect' in sys.argv:
        print('offer keys:', sorted(offer), '\noffer SDP:\n' + offer['sdp'])
        print('answer keys:', sorted(answer), '\nanswer SDP:\n' + answer['sdp'])
    assert command('query', **{'call-id': 'ng-smoke@lab.invalid'})['result'] == 'ok'
    assert command('delete', **{'call-id': 'ng-smoke@lab.invalid', 'from-tag': 'smoke-a'})['result'] == 'ok'
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        final = command('query', **{'call-id': 'ng-smoke@lab.invalid'})
        if final['result'] == 'error':
            break
        time.sleep(.1)
    assert final['result'] == 'error', 'session retained after bounded delete wait'
print('PASS isolated NG ping/offer/answer/query/delete and cleanup', flush=True)
