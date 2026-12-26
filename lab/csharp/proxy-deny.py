"""Check that a routed INVITE from an untrusted UDP source cannot relay."""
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
    'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n'
).encode('ascii')
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((ip, port))
    sock.settimeout(0.5)
    deadline = time.monotonic() + 30
    while True:
        assert time.monotonic() < deadline, 'no denial within 30 seconds'
        sock.sendto(request, ('172.29.83.10', 5060))
        try:
            response, source = sock.recvfrom(65535)
        except TimeoutError:
            continue
        assert source == ('172.29.83.10', 5060), source
        if not response.startswith(b'SIP/2.0 100 '):
            break
assert response.startswith(b'SIP/2.0 403 '), response
assert callid.encode('ascii') in response, response
time.sleep(1)
for name in ('a', 'b'):
    capture = subprocess.run(
        ['tcpdump', '-A', '-nn', '-r', f'/artifacts/{name}.pcap'],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    assert callid.encode('ascii') not in capture, f'{label} call appeared at PBX {name}'
Path(f'/artifacts/{label}.txt').write_text(
    f'{callid}: {label} received 403; no packet at either PBX\n', encoding='utf-8'
)
print(f'PASS {label} denied; no PBX packet', flush=True)
