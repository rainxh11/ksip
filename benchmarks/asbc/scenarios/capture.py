import socket
import struct

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
print('CAPTURE_READY', flush=True)
while True:
    packet = sock.recv(65535)
    if len(packet) < 42 or packet[12:14] != b'\x08\x00':
        continue
    ip = packet[14:]
    ihl = (ip[0] & 15) * 4
    if ihl < 20 or len(ip) < ihl + 8 or ip[9] != 17:
        continue
    if socket.inet_ntoa(ip[12:16]) != '172.30.197.10' or socket.inet_ntoa(ip[16:20]) != '172.30.197.11':
        continue
    udp = ip[ihl:]
    if struct.unpack('!H', udp[2:4])[0] != 5060:
        continue
    payload = udp[8:]
    first = payload.split(b'\r\n', 1)[0]
    if first in (b'INVITE sip:100@asterisk-a.invalid SIP/2.0', b'INVITE sip:100@sip.lab.invalid SIP/2.0'):
        print('ALLOWED_INVITE', flush=True)
    elif first.startswith(b'INVITE '):
        print('OTHER_INVITE', flush=True)
    if first == b'INVITE sip:999@sip.lab.invalid SIP/2.0':
        print('DENIED_INVITE', flush=True)
    if b'X-Bench-Untrusted: yes' in payload:
        print('UNTRUSTED_INVITE', flush=True)
    if first.startswith(b'ACK sip:'):
        print('ALLOWED_ACK', flush=True)
    if first.startswith(b'BYE sip:'):
        print('ALLOWED_BYE', flush=True)
    if first.startswith(b'OPTIONS '):
        print('FORWARDED_OPTIONS', flush=True)
