import socket, sys
member = sys.argv[1]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('0.0.0.0', 5060))
    while True:
        data, peer = sock.recvfrom(8192)
        try:
            text = data.decode('ascii'); lines = text.split('\r\n'); method = lines[0].split(' ', 1)[0]
            print(f'{member} received {method}', flush=True)
            if method not in ('OPTIONS', 'INVITE'): continue
            def hdr(key): return next(line.split(':', 1)[1].strip() for line in lines if line.lower().startswith(key.lower() + ':'))
            status = '200 OK' if method == 'OPTIONS' else '486 Busy Here'
            to = hdr('To')
            if method == 'INVITE': to += ';tag=backend'
            vias = [line.split(':', 1)[1].strip() for line in lines if line.lower().startswith('via:')]
            via_headers = ''.join(f'Via: {via}' + (f';received={peer[0]}' if i == 0 else '') + '\r\n' for i, via in enumerate(vias))
            response = (f'SIP/2.0 {status}\r\n{via_headers}From: {hdr("From")}\r\nTo: {to}\r\nCall-ID: {hdr("Call-ID")}\r\nCSeq: {hdr("CSeq")}\r\nX-Backend: {member}\r\nContent-Length: 0\r\n\r\n')
            sock.sendto(response.encode(), peer)
        except (UnicodeError, StopIteration, IndexError): pass
