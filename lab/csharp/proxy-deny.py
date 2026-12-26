"""Prove the INVITE arrived and did not reach either PBX."""
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

trusted = sys.argv[1:] == ['trusted']
ip, port, user = ('172.29.83.20', 5061, '999') if trusted else ('172.29.83.21', 5062, '100')
label = 'trusted-unknown' if trusted else 'untrusted-ingress'
callid = f'csharp-{label}-{uuid.uuid4().hex}@lab.invalid'
request = (
    f'INVITE sip:{user}@sip.lab.invalid SIP/2.0\r\n'
    f'Via: SIP/2.0/UDP {ip}:{port};branch=z9hG4bK-deny;rport\r\n'
    'From: <sip:caller@sip.lab.invalid>;tag=deny\r\n'
    f'To: <sip:{user}@sip.lab.invalid>\r\n'
    f'Call-ID: {callid}\r\nCSeq: 1 INVITE\r\n'
    f'Contact: <sip:caller@{ip}:{port}>\r\n'
    'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n'
).encode('ascii')
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((ip, port))
    sock.sendto(request, ('172.29.83.10', 5060))
    deadline = time.monotonic() + 3
    while True:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        try:
            response, source = sock.recvfrom(65535)
        except TimeoutError:
            assert not trusted, 'no response for trusted unknown user'
            break
        assert not time.monotonic() > deadline, 'response deadline exceeded'
        assert source == ('172.29.83.10', 5060), source
        assert trusted, f'untrusted source received a response: {response!r}'
        assert callid.encode('ascii') in response, response
        if response.startswith(b'SIP/2.0 100 '):
            continue
        assert response.startswith(b'SIP/2.0 403 '), response
        break
time.sleep(1)
for name in ('ingress', 'a', 'b'):
    capture = subprocess.run(
        ['tcpdump', '-A', '-nn', '-r', f'/artifacts/{name}.pcap'],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    if name == 'ingress':
        assert callid.encode('ascii') in capture, f'{label} call did not arrive at KSIP'
    else:
        assert callid.encode('ascii') not in capture, f'{label} call appeared at PBX {name}'
outcome = 'received 403' if trusted else 'silently dropped'
Path(f'/artifacts/{label}.txt').write_text(
    f'{callid}: {label} {outcome}; no packet at either PBX\n', encoding='utf-8'
)
print(f'PASS {label} denied; no PBX packet', flush=True)
