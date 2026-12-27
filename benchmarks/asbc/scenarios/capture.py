import socket

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
print('CAPTURE_READY', flush=True)
while True:
    packet = sock.recv(65535)
    if b'INVITE sip:100@asterisk-a.invalid SIP/2.0' in packet or b'INVITE sip:100@sip.lab.invalid SIP/2.0' in packet:
        print('ALLOWED_INVITE', flush=True)
    if b'INVITE sip:999@sip.lab.invalid SIP/2.0' in packet:
        print('DENIED_INVITE', flush=True)
    if b'X-Bench-Untrusted: yes' in packet:
        print('UNTRUSTED_INVITE', flush=True)
    if b'ACK sip:' in packet:
        print('ALLOWED_ACK', flush=True)
    if b'BYE sip:' in packet:
        print('ALLOWED_BYE', flush=True)
