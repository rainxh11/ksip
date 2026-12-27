"""Inject two explicitly synthetic HEP fixtures for a disposable TTL test."""
import os
import socket
import struct
import time


def chunk(kind, value):
    return struct.pack('!HHH', 0, kind, 6 + len(value)) + value


def send(name, age):
    call_id = os.environ.get('FIXTURE_PREFIX', 'retention') + '-' + name + '@lab.invalid'
    sip = (f'OPTIONS sip:test@lab.invalid SIP/2.0\r\n'
           f'Via: SIP/2.0/UDP 172.29.198.20:5061;branch=z9hG4bK-{name}\r\n'
           f'From: <sip:a@lab.invalid>;tag={name}\r\n'
           f'To: <sip:test@lab.invalid>\r\nCall-ID: {call_id}\r\n'
           f'CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n').encode()
    fields = [(1, b'\x02'), (2, b'\x11'),
              (3, socket.inet_aton('172.29.198.20')),
              (4, socket.inet_aton('172.29.198.11')),
              (7, struct.pack('!H', 5061)), (8, struct.pack('!H', 5060)),
              (9, struct.pack('!I', int(time.time()) - age)),
              (10, struct.pack('!I', 0)), (11, b'\x01'),
              (12, struct.pack('!I', 9001)), (15, sip)]
    body = b''.join(chunk(kind, value) for kind, value in fields)
    packet = b'HEP3' + struct.pack('!H', len(body) + 6) + body
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(packet, (os.environ.get('HOMER_TARGET', '172.29.198.2'), 9060))
    print('sent synthetic fixture', name)


send('old', 2 * 86400)
send('recent', 0)
