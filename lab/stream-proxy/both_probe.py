import socket
import ssl
import select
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
assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
assert client.getpeercert() and client.cipher(), 'unverified ingress TLS leg'
assert client.getsockname() == ('172.29.87.20', 5061)
assert client.getpeername() == ('172.29.87.19', 5061)

def request(call):
    return (f'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
            f'Via: SIP/2.0/TLS 172.29.87.20:5061;branch=z9hG4bK-{call}\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            'To: <sip:100@sip.lab.invalid>\r\n'
            f'Call-ID: {call}\r\nCSeq: 1 INVITE\r\n'
            'Contact: <sip:caller@172.29.87.20:5061>\r\n'
            'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()

buf = b''
MAX_RESPONSE_BYTES = 65535
def read(deadline):
    global buf
    while b'\r\n\r\n' not in buf:
        remaining = deadline - time.monotonic()
        assert remaining > 0, 'response deadline exceeded'
        assert len(buf) < MAX_RESPONSE_BYTES, 'oversized reliable response'
        client.settimeout(remaining)
        part = client.recv(MAX_RESPONSE_BYTES - len(buf))
        assert part, 'reliable ingress closed'
        buf += part
    result, buf = buf.split(b'\r\n\r\n', 1)
    return result

def correlated(packet, call, method):
    assert f'\r\nCall-ID: {call}\r\n'.encode() in packet + b'\r\n', packet
    assert f'\r\nCSeq: 1 {method}\r\n'.encode() in packet + b'\r\n', packet

def receive(call, status, method='INVITE'):
    deadline = time.monotonic() + 5
    while True:
        packet = read(deadline)
        correlated(packet, call, method)
        if packet.startswith(status):
            return packet
        assert packet.startswith(b'SIP/2.0 100 '), packet

def event(timeout=5):
    events.settimeout(timeout)
    packet, peer = events.recvfrom(65535)
    assert peer[0] == '172.29.87.21', peer
    return packet

def upstream(method, call):
    packet = event()
    assert packet.startswith(method.encode() + b' '), packet
    correlated(packet, call, method)
    return packet

def branch(packet):
    via = next(line for line in packet.split(b'\r\n') if line.lower().startswith(b'via:'))
    return via.split(b',', 1)[0].split(b';branch=', 1)[1].split(b';', 1)[0].strip()

def quiet(seconds, trying_call=None):
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        ready = [client] if client.pending() or b'\r\n\r\n' in buf else select.select([client, events], [], [], remaining)[0]
        if events in ready:
            raise AssertionError(f'unexpected upstream activity or replay: {event()!r}')
        if client in ready:
            packet = read(deadline)
            assert trying_call and packet.startswith(b'SIP/2.0 100 '), packet
            correlated(packet, trying_call, 'INVITE')

call = uuid.uuid4().hex
client.sendall(request(call))
receive(call, b'SIP/2.0 486 ')
verified = event().decode().split()
assert verified[0] == 'TLS_VERIFIED' and len(verified) == 3, verified
assert verified[1].split(':')[0] == '172.29.87.19', verified
assert verified[2] == '172.29.87.21:5061', verified
wire = upstream('INVITE', call)
assert wire.count(b'SIP/2.0/TLS ') == 2, wire
assert branch(upstream('ACK', call)) == branch(wire)
print('PASS mTLS ingress to independent mTLS upstream: INVITE/486/ACK', flush=True)

call = 'cancel-' + uuid.uuid4().hex
invite = request(call)
client.sendall(invite)
ringing = receive(call, b'SIP/2.0 180 ')
assert b'To: <sip:100@sip.lab.invalid>;tag=uas' in ringing, ringing
forwarded = upstream('INVITE', call)
# No keepalive or SIP traffic can renew either clean-boundary deadline here.
# Both verified TLS legs must remain the same across the old five-second limit.
quiet(5.6)
client.sendall(invite.replace(b'INVITE sip:', b'CANCEL sip:', 1).replace(b'CSeq: 1 INVITE', b'CSeq: 1 CANCEL'))
responses = []
deadline = time.monotonic() + 5
while not any(response.startswith(b'SIP/2.0 487 ') for response in responses):
    response = read(deadline)
    method = 'CANCEL' if response.startswith(b'SIP/2.0 200 ') else 'INVITE'
    correlated(response, call, method)
    assert response.startswith((b'SIP/2.0 200 ', b'SIP/2.0 487 ')), response
    if response.startswith(b'SIP/2.0 487 '):
        assert b'To: <sip:100@sip.lab.invalid>;tag=uas' in response, response
    responses.append(response)
assert any(response.startswith(b'SIP/2.0 200 ') and b'CSeq: 1 CANCEL' in response for response in responses)
assert branch(upstream('CANCEL', call)) == branch(forwarded)
assert branch(upstream('ACK', call)) == branch(forwarded)
print('PASS distinct verified mTLS legs: 5.6s quiet then matching CANCEL/200/487/native ACK', flush=True)

call = 'partial-' + uuid.uuid4().hex
client.sendall(request(call))
upstream('INVITE', call)
assert event() == f'PARTIAL_STARTED {call}'.encode()
outcome = event(8.5).decode().split()
assert len(outcome) == 4 and outcome[:2] == ['PARTIAL_CLOSED', call], outcome
elapsed, trickles = float(outcome[2]), int(outcome[3])
# Allow scheduler/polling tolerance, while rejecting a per-byte deadline reset
# or a premature close. The fixture waits for KSIP's EOF before closing itself.
assert 4.5 <= elapsed <= 6.5 and trickles >= 8, outcome
quiet(1.2, trying_call=call)
next_call = 'after-partial-' + uuid.uuid4().hex
client.sendall(request(next_call))
receive(next_call, b'SIP/2.0 503 ')
quiet(1.2)
print(f'PASS outbound mTLS incomplete response trickle: KSIP closed at {elapsed:.3f}s, no replay, next request fails closed', flush=True)
client.close()
