"""Independent synthetic SIP UAS and byte-preserving PCMU echo endpoint."""
import json
import re
import select
import socket
import time

IP = '172.29.105.11'
KSIP = '172.29.105.10'
SOURCE = '172.29.105.20'
events = []
responses = {}


def values(packet, name):
    return re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)


def field(packet, name):
    found = values(packet, name)
    assert len(found) == 1, f'invalid {name}'
    return found[0].strip()


def response(packet, body=''):
    headers = ['SIP/2.0 200 OK']
    for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq'):
        for value in values(packet, name):
            if name == 'To' and ';tag=' not in value:
                value += ';tag=fault-peer'
            headers.append(f'{name}: {value}')
    if field(packet, 'CSeq').endswith(' INVITE'):
        headers.extend(f'Record-Route: {value}' for value in values(packet, 'Record-Route'))
        headers.append(f'Contact: <sip:100@{IP}:5060>')
    if body:
        headers.append('Content-Type: application/sdp')
    headers.append(f'Content-Length: {len(body.encode())}')
    return ('\r\n'.join(headers) + '\r\n\r\n' + body).encode()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        sip.bind((IP, 5060))
        rtp.bind((IP, 12002))
        control.bind((IP, 9000))
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            for current in select.select([sip, rtp, control], [], [], .1)[0]:
                data, sender = current.recvfrom(16385)
                assert len(data) <= 16384, 'peer packet bound exceeded'
                if current is control:
                    if sender[0] == SOURCE:
                        control.sendto(json.dumps({'ok': True, 'events': events}).encode(), sender)
                    continue
                if current is rtp:
                    assert sender[0] == '172.29.105.13', 'RTP bypassed relay'
                    rtp.sendto(data, sender)
                    continue
                assert sender[0] == KSIP, 'SIP bypassed proxy'
                text = data.decode('ascii')
                callid, cseq = field(text, 'Call-ID'), field(text, 'CSeq')
                method = text.split(' ', 1)[0]
                assert len(events) < 64, 'peer event bound exceeded'
                events.append({'call_id': callid, 'method': method, 'cseq': cseq})
                if method == 'INVITE':
                    key = (callid, cseq)
                    if key not in responses:
                        assert len(responses) < 8, 'peer dialog bound exceeded'
                        body = text.split('\r\n\r\n', 1)[1]
                        assert re.search(r'(?m)^c=IN IP4 172\.29\.105\.13\r?$', body), 'offer bypassed relay'
                        port = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\r|\s|$)', body)
                        assert port and 30000 <= int(port.group(1)) <= 30100, 'offer relay port invalid'
                        sdp = (f'v=0\r\no=peer 1 1 IN IP4 {IP}\r\ns=fault recovery\r\nc=IN IP4 {IP}\r\n'
                               't=0 0\r\nm=audio 12002 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
                        responses[key] = response(text, sdp)
                    sip.sendto(responses[key], sender)
                elif method == 'BYE':
                    sip.sendto(response(text), sender)
                elif method != 'ACK':
                    raise ValueError('unexpected peer method')
        raise RuntimeError('peer lifetime bound exceeded')


if __name__ == '__main__':
    main()
