import socket
import time
import uuid

source = ('172.29.87.20', 5061)
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client.bind(source)
client.settimeout(5)
events = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
events.bind(('172.29.87.20', 9090))
events.settimeout(5)

def request(call):
    return (f'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP 172.29.87.20:5061;branch=z9hG4bK-{call}\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            'To: <sip:100@sip.lab.invalid>\r\n'
            f'Call-ID: {call}\r\nCSeq: 1 INVITE\r\n'
            'Contact: <sip:caller@172.29.87.20:5061>\r\n'
            'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()

def receive(target, status, call):
    while True:
        packet, peer = client.recvfrom(65535)
        if peer == target and f'Call-ID: {call}\r\n'.encode() in packet and packet.startswith(status):
            return packet

def values(packet, name):
    return [value.strip() for line in packet.split(b'\r\n')[1:]
            if line.lower().startswith(name.lower() + b':')
            for value in line.split(b':', 1)[1].split(b',')]

def dialog_identity(packet, call, cseq, reverse=False):
    assert values(packet, b'Call-ID') == [call.encode()], packet
    assert values(packet, b'CSeq') == [cseq], packet
    caller = b'<sip:caller@sip.lab.invalid>;tag=caller'
    callee = b'<sip:100@sip.lab.invalid>;tag=uas'
    assert values(packet, b'From') == [callee if reverse else caller], packet
    assert values(packet, b'To') == [caller if reverse else callee], packet
    assert not values(packet, b'Route'), packet

def exercise(target, transport):
    call = uuid.uuid4().hex
    client.sendto(request(call), target)
    receive(target, b'SIP/2.0 486 ', call)
    invite, _ = events.recvfrom(65535)
    assert invite.startswith(b'INVITE '), invite
    assert b'Via: SIP/2.0/' + transport.encode() in invite, invite
    assert events.recvfrom(65535)[0].startswith(b'ACK ')
    print('PASS outbound', transport, 'INVITE/486/ACK', flush=True)

    call = 'cancel-' + uuid.uuid4().hex
    invite = request(call)
    client.sendto(invite, target)
    receive(target, b'SIP/2.0 180 ', call)
    assert events.recvfrom(65535)[0].startswith(b'INVITE ')
    cancel = invite.replace(b'INVITE sip:', b'CANCEL sip:', 1).replace(b'CSeq: 1 INVITE', b'CSeq: 1 CANCEL')
    client.sendto(cancel, target)
    got = []
    while not any(packet.startswith(b'SIP/2.0 487 ') for packet in got):
        packet, peer = client.recvfrom(65535)
        if peer == target and f'Call-ID: {call}\r\n'.encode() in packet:
            got.append(packet)
    assert any(packet.startswith(b'SIP/2.0 200 ') and b'CSeq: 1 CANCEL' in packet for packet in got), got
    assert events.recvfrom(65535)[0].startswith(b'CANCEL ')
    assert events.recvfrom(65535)[0].startswith(b'ACK ')
    print('PASS outbound', transport, 'CANCEL/487/ACK', flush=True)

    call = 'dialog-' + uuid.uuid4().hex
    client.sendto(request(call), target)
    accepted = receive(target, b'SIP/2.0 200 ', call)
    dialog_identity(accepted, call, b'1 INVITE')
    forwarded = events.recvfrom(65535)[0]
    assert forwarded.startswith(b'INVITE '), forwarded
    routes = values(forwarded, b'Record-Route')
    scheme = 'sips' if transport == 'TLS' else 'sip'
    assert routes == [f'<{scheme}:{target[0]}:5060;transport=tcp;lr>'.encode(),
                      f'<sip:{target[0]}:5060;transport=udp;lr>'.encode()], forwarded
    assert values(accepted, b'Record-Route') == routes, accepted
    learned_routes = ''.join(f'Route: {route.decode()}\r\n' for route in reversed(values(accepted, b'Record-Route')))
    ack = (f'ACK sip:100@asterisk-a.invalid SIP/2.0\r\n'
           f'Via: SIP/2.0/UDP 172.29.87.20:5061;branch=z9hG4bK-ack-{call}\r\n'
           'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
           'To: <sip:100@sip.lab.invalid>;tag=uas\r\n'
           f'Call-ID: {call}\r\nCSeq: 1 ACK\r\n{learned_routes}'
           'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode()
    client.sendto(ack, target)
    forwarded_ack = events.recvfrom(65535)[0]
    assert forwarded_ack.startswith(b'ACK sip:100@asterisk-a.invalid SIP/2.0\r\n'), forwarded_ack
    dialog_identity(forwarded_ack, call, b'1 ACK')
    while True:
        bye, peer = client.recvfrom(65535)
        if peer == target and f'Call-ID: {call}\r\n'.encode() in bye and bye.startswith(b'BYE '):
            break
    assert b'Via: SIP/2.0/UDP ' in bye, bye
    assert bye.startswith(b'BYE sip:caller@172.29.87.20:5061 SIP/2.0\r\n'), bye
    dialog_identity(bye, call, b'2 BYE', reverse=True)
    fields = [line for line in bye.split(b'\r\n')[1:] if line.lower().startswith((b'via:', b'from:', b'to:', b'call-id:', b'cseq:'))]
    client.sendto(b'SIP/2.0 200 OK\r\n' + b'\r\n'.join(fields) + b'\r\nContent-Length: 0\r\n\r\n', target)
    bye_ok = events.recvfrom(65535)[0]
    assert bye_ok.startswith(b'SIP/2.0 200 '), bye_ok
    dialog_identity(bye_ok, call, b'2 BYE', reverse=True)
    print('PASS outbound', transport, 'learned mixed-transport Record-Route 200/ACK and reverse BYE/200', flush=True)

time.sleep(2)
exercise(('172.29.87.15', 5060), 'TCP')
exercise(('172.29.87.16', 5060), 'TLS')

target = ('172.29.87.15', 5060)
call = 'drop-' + uuid.uuid4().hex
invite = request(call)
client.sendto(invite, target)
assert events.recvfrom(65535)[0].startswith(b'INVITE ')
time.sleep(.2)
cancel = invite.replace(b'INVITE sip:', b'CANCEL sip:', 1).replace(b'CSeq: 1 INVITE', b'CSeq: 1 CANCEL')
client.sendto(cancel, target)
cancel_ok = receive(target, b'SIP/2.0 200 ', call)
assert b'CSeq: 1 CANCEL' in cancel_ok, cancel_ok
next_call = 'after-drop-' + uuid.uuid4().hex
client.sendto(request(next_call), target)
receive(target, b'SIP/2.0 503 ', next_call)
events.settimeout(1.2)
try:
    duplicate, _ = events.recvfrom(65535)
    raise AssertionError(f'unexpected send after uncertain failure: {duplicate[:80]!r}')
except TimeoutError:
    pass
print('PASS disconnected upstream: native CANCEL, fail closed and no replay', flush=True)

events.settimeout(5)
target = ('172.29.87.16', 5060)
call = 'close-' + uuid.uuid4().hex
client.sendto(request(call), target)
assert events.recvfrom(65535)[0].startswith(b'INVITE ')
receive(target, b'SIP/2.0 486 ', call)
print('PASS final response received before reliable peer closes', flush=True)
