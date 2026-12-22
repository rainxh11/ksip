"""Synthetic UDP UAS that records counts, not SIP packets."""
import re
import os
import socket
import time
from pathlib import Path
OUT = Path('/artifacts')
SERVER = ('172.29.90.10', 5060)
MODE = os.environ.get('LAB_MODE', 'baseline')
if MODE not in ('baseline', 'revoke'): raise ValueError('invalid mode')

def field(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    if not match: raise AssertionError('missing SIP field')
    return match.group(1).strip()

def reply(packet, status, reason, to_tag):
    vias = re.findall(r'(?im)^Via\s*:\s*([^\r\n]+)', packet)
    routes = re.findall(r'(?im)^Record-Route\s*:\s*([^\r\n]+)', packet)
    if not vias: raise AssertionError('missing Via')
    to = field(packet, 'To')
    if ';tag=' not in to.lower(): to += ';tag=' + to_tag
    lines = [f'SIP/2.0 {status} {reason}'] + [f'Via: {v}' for v in vias]
    lines += [f'From: {field(packet, "From")}', f'To: {to}', f'Call-ID: {field(packet, "Call-ID")}', f'CSeq: {field(packet, "CSeq")}']
    lines += [f'Record-Route: {route}' for route in routes]
    if status == 200 and field(packet, 'CSeq').endswith(' INVITE'):
        lines.append('Contact: <sip:100@172.29.90.11:5060>')
    return ('\r\n'.join(lines) + '\r\nContent-Length: 0\r\n\r\n').encode('ascii')

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('172.29.90.11', 5060)); sock.settimeout(.2)
    (OUT / 'upstream-ready').write_text('ready\n', encoding='ascii')
    deadline = time.monotonic() + 15
    count = 0; ack = False; bye = False; call_id = None
    while time.monotonic() < deadline and not (OUT / 'probe-done').exists():
        try: raw, peer = sock.recvfrom(65535)
        except TimeoutError: continue
        if peer != SERVER: raise AssertionError('unexpected source')
        packet = raw.decode('ascii')
        if MODE == 'revoke': raise AssertionError('unexpected upstream request after revocation')
        if packet.startswith('INVITE '):
            count += 1
            if count != 1 or not (OUT / 'service-release').exists(): raise AssertionError('unexpected or early INVITE')
            call_id = field(packet, 'Call-ID')
            sock.sendto(reply(packet, 200, 'OK', 'service-swap'), peer)
        elif packet.startswith('ACK '):
            if call_id is None or field(packet, 'Call-ID') != call_id: raise AssertionError('wrong ACK')
            ack = True
        elif packet.startswith('BYE '):
            if not ack or field(packet, 'Call-ID') != call_id: raise AssertionError('wrong BYE order')
            sock.sendto(reply(packet, 200, 'OK', 'service-swap'), peer); bye = True
    (OUT / 'upstream-count').write_text(str(count), encoding='ascii')
    if MODE == 'revoke':
        if not (OUT / 'probe-done').exists() or count != 0: raise AssertionError('incomplete zero-request observation')
        print('PASS no upstream requests', flush=True)
        return
    if count != 1 or not ack or not bye: raise AssertionError('incomplete upstream signaling')
    print('PASS upstream one INVITE ACK BYE', flush=True)

if __name__ == '__main__': main()
