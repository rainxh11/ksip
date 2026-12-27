"""Independent SIP endpoints and HEP decoder; all data is synthetic and ephemeral."""
import ipaddress
import re
import select
import socket
import struct
import time

K = ('172.29.217.10', 5060)
C = ('172.29.217.20', 5061)
P = ('172.29.217.20', 5062)
RELAY = '172.29.217.12'
CID = 'observe-media@lab.invalid'
SECRET = 'SYNTHETIC_PRIVATE_SENTINEL'


def field(message, name):
    found = re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', message)
    assert found, f'missing {name}'
    return found[0].strip()


def body(message):
    return message.split('\r\n\r\n', 1)[1]


def sdp(ip, port):
    return (f'v=0\r\no=- 1 1 IN IP4 {ip}\r\ns={SECRET}\r\nc=IN IP4 {ip}\r\n'
            f't=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n'
            'a=sendrecv\r\n')


def message(start, headers, content=''):
    return (start + '\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in headers)
            + ('Content-Type: application/sdp\r\n' if content else '')
            + f'Content-Length: {len(content.encode())}\r\n\r\n' + content).encode()


def receive(sock, prefix):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        sock.settimeout(deadline - time.monotonic())
        data, src = sock.recvfrom(65535)
        assert src == K, 'unexpected SIP sender'
        if data.startswith(prefix):
            return data.decode('ascii')
    raise AssertionError('expected SIP message missing')


def decode(data):
    assert data[:4] == b'HEP3' and int.from_bytes(data[4:6], 'big') == len(data)
    fields, pos = {}, 6
    while pos < len(data):
        vendor, kind, size = struct.unpack_from('!HHH', data, pos)
        assert vendor == 0 and size > 6 and pos + size <= len(data) and kind not in fields
        fields[kind] = data[pos + 6:pos + size]
        pos += size
    assert pos == len(data) and fields[2] == b'\x11' and int.from_bytes(fields[12], 'big') == 1001
    src, dst = [(str(ipaddress.ip_address(fields[i])), int.from_bytes(fields[i + 4], 'big')) for i in (3, 4)]
    assert SECRET.encode() not in data
    payload = fields[15].decode('ascii')
    assert body(payload) == '' and field(payload, 'Content-Length') == '0'
    return src, dst, payload


def relay_sdp(text, original):
    transformed = body(text)
    assert transformed != original and SECRET in transformed, 'wire SDP or private attribute changed unexpectedly'
    assert f'c=IN IP4 {RELAY}\r\n' in transformed, 'wire SDP missing relay address'
    port = int(re.search(r'(?m)^m=audio (\d+) RTP/AVP 0', transformed).group(1))
    assert 30000 <= port <= 30100, 'wire SDP port outside relay range'
    assert int(field(text, 'Content-Length')) == len(transformed.encode())


def main():
    with socket.socket(type=socket.SOCK_DGRAM) as hep, socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket(type=socket.SOCK_DGRAM) as peer:
        for sock, addr in ((hep, ('172.29.217.20', 9060)), (client, C), (peer, P)):
            sock.bind(addr)
        time.sleep(2)
        offer = sdp(C[0], 12000)
        headers = [('Via', f'SIP/2.0/UDP {C[0]}:{C[1]};branch=z9hG4bK-media;rport'),
                   ('From', '<sip:caller@sip.lab.invalid>;tag=caller'), ('To', '<sip:100@sip.lab.invalid>'),
                   ('Call-ID', CID), ('CSeq', '1 INVITE'), ('Contact', f'<sip:caller@{C[0]}:{C[1]}>'),
                   ('Max-Forwards', '70'), ('X-Private', SECRET)]
        invite = message('INVITE sip:100@sip.lab.invalid SIP/2.0', headers, offer)
        client.sendto(invite, K)
        try:
            forwarded = receive(peer, b'INVITE ')
        except OSError:
            replies = []
            while select.select([client], [], [], 0)[0]:
                replies.append(client.recv(65535).decode('ascii', errors='replace').splitlines()[0])
            if replies:
                raise AssertionError(f'forwarded INVITE missing; caller received {replies}') from None
            raise
        relay_sdp(forwarded, offer)
        assert SECRET in field(forwarded, 'X-Private')
        answer = sdp(P[0], 12002)
        response_headers = []
        for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq', 'Record-Route'):
            for value in re.findall(rf'(?im)^{name}\s*:\s*([^\r\n]+)', forwarded):
                response_headers.append((name, value + (';tag=peer' if name == 'To' else '')))
        response_headers += [('Contact', f'<sip:100@{P[0]}:{P[1]}>'), ('X-Private', SECRET)]
        peer.sendto(message('SIP/2.0 200 OK', response_headers, answer), K)
        final = receive(client, b'SIP/2.0 200')
        relay_sdp(final, answer)
        assert SECRET in field(final, 'X-Private')
        target = re.search(r'<(sip:[^>]+)>', field(final, 'Contact')).group(1)
        routes = re.findall(r'(?im)^Record-Route:\s*([^\r\n]+)', final)
        assert routes
        for method, seq in [('ACK', 1), ('BYE', 2)]:
            dialog = [('Via', f'SIP/2.0/UDP {C[0]}:{C[1]};branch=z9hG4bK-{method};rport'),
                      ('From', field(final, 'From')), ('To', field(final, 'To')),
                      ('Call-ID', CID), ('CSeq', f'{seq} {method}'), ('Max-Forwards', '70')]
            dialog.extend(('Route', route) for route in reversed(routes))
            client.sendto(message(f'{method} {target} SIP/2.0', dialog), K)
            received = receive(peer, (method + ' ').encode())
            assert field(received, 'Call-ID') == CID
        reply = [(name, value) for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq')
                 for value in re.findall(rf'(?im)^{name}:\s*([^\r\n]+)', received)]
        peer.sendto(message('SIP/2.0 200 OK', reply), K)
        assert field(receive(client, b'SIP/2.0 200'), 'CSeq') == '2 BYE'
        time.sleep(.5)
        records = []
        while select.select([hep], [], [], .1)[0]:
            records.append(decode(hep.recv(65535)))
        records = [r for r in records if CID in r[2]]
        expected = [(C, K, 'INVITE '), (K, P, 'INVITE '), (P, K, 'SIP/2.0 200'), (K, C, 'SIP/2.0 200')]
        expected.extend([(C, K, 'ACK '), (K, P, 'ACK '), (C, K, 'BYE '), (K, P, 'BYE '),
                         (P, K, 'SIP/2.0 200'), (K, C, 'SIP/2.0 200')])
        index = 0
        for src, dst, start in expected:
            while index < len(records) and not (records[index][:2] == (src, dst) and records[index][2].startswith(start)):
                index += 1
            assert index < len(records), f'missing HEP direction {src} -> {dst} {start}'
            index += 1
        invites = [r for r in records if r[2].startswith('INVITE ')]
        assert field(invites[0][2], 'Via') != field(invites[1][2], 'Via')
        print(f'PASS real RTPengine offer and answer rewrites, ACK and BYE; {len(records)} call records')
        print('PASS synthetic secrets present on SIP wire and absent from HEP; all HEP bodies stripped')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, ValueError, KeyError, IndexError, AttributeError, struct.error) as error:
        raise SystemExit(f'FAIL {error}') from None
