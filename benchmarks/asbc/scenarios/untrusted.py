import socket

packet = (b'INVITE sip:100@sip.lab.invalid SIP/2.0\r\n'
          b'Via: SIP/2.0/UDP 172.30.197.21:5062;branch=z9hG4bK-untrusted;rport\r\n'
          b'From: <sip:caller@sip.lab.invalid>;tag=untrusted\r\n'
          b'To: <sip:100@sip.lab.invalid>\r\nCall-ID: untrusted@bench.invalid\r\n'
          b'CSeq: 1 INVITE\r\nMax-Forwards: 70\r\nX-Bench-Untrusted: yes\r\nContent-Length: 0\r\n\r\n')
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('172.30.197.21', 5062))
    sock.settimeout(2)
    sock.sendto(packet, ('172.30.197.10', 5060))
    health = (packet.replace(b'INVITE', b'OPTIONS')
              .replace(b'sip:100@', b'sip:health@')
              .replace(b'untrusted', b'untrusted-health'))
    sock.sendto(health, ('172.30.197.10', 5060))
    try:
        sock.recvfrom(65535)
    except TimeoutError:
        print('untrusted INVITE and domain health OPTIONS silently dropped')
    else:
        raise SystemExit('untrusted ingress received a response')
