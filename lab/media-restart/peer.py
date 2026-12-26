"""Independent multi-dialog SIP UAS with real relay-only PCMU echo."""
import json
import re
import secrets
import select
import socket
import time

IP = '172.29.106.11'
KSIP = '172.29.106.10'
SOURCE = '172.29.106.20'
RELAY = '172.29.106.13'
events = []
responses = {}


def values(text, name):
    return re.findall(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', text)


def field(text, name):
    found = values(text, name)
    assert len(found) == 1, f'invalid {name}'
    return found[0].strip()


def reply(request, to_tag, body=''):
    lines = ['SIP/2.0 200 OK']
    for name in ('Via', 'From', 'To', 'Call-ID', 'CSeq'):
        for value in values(request, name):
            if name == 'To' and ';tag=' not in value:
                value += f';tag={to_tag}'
            lines.append(f'{name}: {value}')
    if field(request, 'CSeq').endswith(' INVITE'):
        lines.extend(f'Record-Route: {value}' for value in values(request, 'Record-Route'))
        lines.append(f'Contact: <sip:100@{IP}:5060>')
    if body:
        lines.append('Content-Type: application/sdp')
    lines.append(f'Content-Length: {len(body.encode())}')
    return ('\r\n'.join(lines) + '\r\n\r\n' + body).encode()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sip, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rtp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        sip.bind((IP, 5060))
        rtp.bind((IP, 12002))
        control.bind((IP, 9000))
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            for current in select.select([sip, rtp, control], [], [], .1)[0]:
                data, sender = current.recvfrom(16385)
                assert len(data) <= 16384, 'peer datagram bound exceeded'
                if current is control:
                    if sender[0] == SOURCE:
                        control.sendto(json.dumps({'ok': True, 'events': events}).encode(), sender)
                    continue
                if current is rtp:
                    assert sender[0] == RELAY, 'RTP bypassed real relay'
                    rtp.sendto(data, sender)
                    continue
                assert sender[0] == KSIP, 'SIP bypassed KSIP'
                text = data.decode('ascii')
                method = text.split(' ', 1)[0]
                call_id, from_value, cseq = field(text, 'Call-ID'), field(text, 'From'), field(text, 'CSeq')
                assert len(events) < 64, 'peer event bound exceeded'
                events.append({'call_id': call_id, 'from': from_value, 'cseq': cseq, 'method': method, 'time': time.time()})
                if method == 'INVITE':
                    vias = values(text, 'Via')
                    assert vias, 'missing transaction Via'
                    key = (call_id, from_value, cseq, tuple(vias))
                    if key not in responses:
                        assert len(responses) < 8, 'peer transaction bound exceeded'
                        body = text.split('\r\n\r\n', 1)[1]
                        assert int(field(text, 'Content-Length')) == len(body.encode()), 'offer body length mismatch'
                        assert re.search(r'(?m)^c=IN IP4 172\.29\.106\.13\r?$', body), 'offer bypassed relay'
                        audio = re.search(r'(?m)^m=audio (\d+) RTP/AVP 0(?:\s|\r|$)', body)
                        assert audio and 30000 <= int(audio.group(1)) <= 30100, 'offer relay port invalid'
                        sdp = (f'v=0\r\no=peer 1 1 IN IP4 {IP}\r\ns=restart echo\r\nc=IN IP4 {IP}\r\n'
                               't=0 0\r\nm=audio 12002 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
                        responses[key] = reply(text, 'restart-peer-' + secrets.token_hex(8), sdp)
                    sip.sendto(responses[key], sender)
                elif method == 'BYE':
                    sip.sendto(reply(text, ''), sender)
                elif method != 'ACK':
                    raise ValueError('unexpected peer method')
        raise RuntimeError('peer lifetime bound exceeded')


if __name__ == '__main__':
    main()
