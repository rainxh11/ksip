import socket
import ssl
import time
import uuid

events = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
events.bind(('172.29.87.20', 9090))
events.settimeout(5)
raw = socket.socket()
raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
raw.bind(('172.29.87.20', 5061))
raw.settimeout(5)
time.sleep(2)
raw.connect(('172.29.87.19', 5061))
context = ssl.create_default_context(cafile='/certs/ca.crt')
context.load_cert_chain('/certs/client.crt', '/certs/client.key')
client = context.wrap_socket(raw, server_hostname='ksip.lab.invalid')

def request(call):
    return (f'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
            f'Via: SIP/2.0/TLS 172.29.87.20:5061;branch=z9hG4bK-{call}\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            'To: <sip:100@sip.lab.invalid>\r\n'
            f'Call-ID: {call}\r\nCSeq: 1 INVITE\r\n'
            'Contact: <sip:caller@172.29.87.20:5061>\r\n'
            'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()

buf = b''
def read():
    global buf
    while b'\r\n\r\n' not in buf:
        part = client.recv(65535)
        assert part, 'reliable ingress closed'
        buf += part
    result, buf = buf.split(b'\r\n\r\n', 1)
    return result

call = uuid.uuid4().hex
client.sendall(request(call))
while not read().startswith(b'SIP/2.0 486 '):
    pass
wire = events.recvfrom(65535)[0]
assert wire.startswith(b'INVITE ')
assert wire.count(b'SIP/2.0/TLS ') == 2, wire
assert events.recvfrom(65535)[0].startswith(b'ACK ')
print('PASS mTLS ingress to independent mTLS upstream: INVITE/486/ACK', flush=True)

call = 'cancel-' + uuid.uuid4().hex
invite = request(call)
client.sendall(invite)
while not read().startswith(b'SIP/2.0 180 '):
    pass
assert events.recvfrom(65535)[0].startswith(b'INVITE ')
client.sendall(invite.replace(b'INVITE sip:', b'CANCEL sip:', 1).replace(b'CSeq: 1 INVITE', b'CSeq: 1 CANCEL'))
responses = []
while not any(response.startswith(b'SIP/2.0 487 ') for response in responses):
    responses.append(read())
assert any(response.startswith(b'SIP/2.0 200 ') and b'CSeq: 1 CANCEL' in response for response in responses)
assert events.recvfrom(65535)[0].startswith(b'CANCEL ')
assert events.recvfrom(65535)[0].startswith(b'ACK ')
print('PASS mTLS ingress to independent mTLS upstream: CANCEL/487/ACK', flush=True)
client.close()
