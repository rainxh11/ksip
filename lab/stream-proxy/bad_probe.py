import socket

client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.bind(('172.29.87.20', 5061))
client.settimeout(5)
events = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
events.bind(('172.29.87.20', 9090))
events.settimeout(5)
request = (b'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
           b'Via: SIP/2.0/UDP 172.29.87.20:5061;branch=z9hG4bK-bad\r\n'
           b'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
           b'To: <sip:100@sip.lab.invalid>\r\nCall-ID: bad-tls\r\nCSeq: 1 INVITE\r\n'
           b'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
client.sendto(request, ('172.29.87.17', 5060))
assert client.recvfrom(65535)[0].startswith(b'SIP/2.0 503 ')
assert events.recvfrom(65535)[0] == b'TLS_REJECTED'
print('PASS wrong TLS server name rejected; no UDP fallback', flush=True)
