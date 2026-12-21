"""Synthetic registered-calling checks; never persist credentials or SIP packets."""
import re
import socket
import sys
import time
from pathlib import Path
import register as r
from call_common import install_correlated_exchange

install_correlated_exchange(r)

OUT = Path('/artifacts')
SERVER = r.SERVER
BOB = 'sip:bob@sip.lab.invalid'
PROXY_ROUTE = '<sip:172.29.85.10:5060;lr>'
CALL_COUNTER = 0


def wait_marker(name, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (OUT / name).exists():
            return
        time.sleep(0.05)
    raise AssertionError('peer readiness timed out')


def make_request(method, uri, *, identity='alice', seq=1, tag=None, peer_port=5061, call_id=None):
    call_id = call_id or f'call-{r.branch()}@lab.invalid'
    to_uri = f'sip:bob@{r.REALM}' if tag else uri
    to = f'<{to_uri}>' + (f';tag={tag}' if tag else '')
    route = f'Route: {PROXY_ROUTE}\r\n' if tag else ''
    packet = (f'{method} {uri} SIP/2.0\r\n'
              f'Via: SIP/2.0/UDP {r.IP}:{peer_port};branch={r.branch()};rport\r\n'
              f'From: <sip:{identity}@{r.REALM}>;tag=alice-call\r\n'
              f'To: {to}\r\nCall-ID: {call_id}\r\nCSeq: {seq} {method}\r\n'
              f'Max-Forwards: 70\r\n{route}'
              f'Contact: <sip:{identity}@{r.IP}:{peer_port}>\r\n'
              'Content-Length: 0\r\n\r\n').encode('ascii')
    return packet, call_id


def final_response(sock, call_id, method, timeout=3, seq=1, require_progress=False, require_trying=False, forbid_trying=False):
    deadline = time.monotonic() + timeout
    provisional = []
    while time.monotonic() < deadline:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            raw, peer = sock.recvfrom(65535)
        except TimeoutError:
            return None
        if peer != SERVER:
            raise AssertionError('unexpected response source')
        packet = raw.decode('ascii')
        if packet.startswith('INVITE '):
            raise AssertionError('unexpected downstream INVITE')
        match = re.match(r'SIP/2\.0 (\d{3}) ', packet)
        if not match or r.field(packet, 'Call-ID') != call_id:
            continue
        cseq = r.field(packet, 'CSeq') or ''
        if cseq != f'{seq} {method}':
            continue
        status = int(match.group(1))
        if status < 200:
            provisional.append(status)
            continue
        if require_progress and (100 not in provisional or 180 not in provisional or provisional.index(100) > provisional.index(180)):
            raise AssertionError('missing or out-of-order provisional responses')
        if require_trying and 100 not in provisional:
            raise AssertionError('admitted request had no 100 Trying')
        if forbid_trying and 100 in provisional:
            raise AssertionError('denied source reached transaction dispatch')
        return status, packet
    return None


def denied(uri=BOB, *, identity='alice', port=5061, expected=None, require_trying=False, forbid_trying=False):
    sock = r.SOCK
    if port != 5061:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((r.IP, port))
    try:
        packet, call_id = make_request('INVITE', uri, identity=identity, peer_port=port)
        sock.sendto(packet, SERVER)
        result = final_response(sock, call_id, 'INVITE', timeout=2, require_trying=require_trying, forbid_trying=forbid_trying)
        if expected is not None and (result is None or result[0] != expected):
            raise AssertionError('unexpected failure status')
        if result is not None:
            if expected is None and result[0] not in (403, 404, 480, 481):
                raise AssertionError('denied request produced unexpected status')
            original = packet.decode('ascii')
            via = r.field(original, 'Via')
            sender = r.field(original, 'From')
            to = r.field(result[1], 'To')
            if not via or not sender or not to or ';tag=' not in to.lower():
                raise AssertionError('invalid denial response')
            ack = (f'ACK {uri} SIP/2.0\r\nVia: {via}\r\nFrom: {sender}\r\n'
                   f'To: {to}\r\nCall-ID: {call_id}\r\nCSeq: 1 ACK\r\n'
                   'Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n').encode('ascii')
            sock.sendto(ack, SERVER)
    finally:
        if sock is not r.SOCK:
            sock.close()


def call():
    packet, call_id = make_request('INVITE', BOB)
    r.SOCK.sendto(packet, SERVER)
    result = final_response(r.SOCK, call_id, 'INVITE', timeout=8, require_progress=True)
    if not result or result[0] != 200:
        raise AssertionError('INVITE did not receive 200')
    response = result[1]
    route = r.field(response, 'Record-Route') or ''
    if PROXY_ROUTE.lower() not in route.lower():
        raise AssertionError('missing proxy Record-Route')
    to = r.field(response, 'To') or ''
    match = re.search(r'(?:^|;)tag=([A-Za-z0-9_.!%*+`\'~-]+)', to, re.I)
    if not match:
        raise AssertionError('missing response To tag')
    contact = r.field(response, 'Contact') or ''
    if contact.lower() != '<sip:bob@172.29.85.21:5061>':
        raise AssertionError('unexpected callee Contact')
    target = 'sip:bob@172.29.85.21:5061'
    ack, _ = make_request('ACK', target, tag=match.group(1), call_id=call_id)
    r.SOCK.sendto(ack, SERVER)
    # Caller registration expires while this established dialog remains active.
    time.sleep(3.2)
    bye, _ = make_request('BYE', target, seq=2, tag=match.group(1), call_id=call_id)
    r.SOCK.sendto(bye, SERVER)
    result = final_response(r.SOCK, call_id, 'BYE', timeout=8, seq=2)
    if not result or result[0] != 200:
        raise AssertionError('BYE did not receive 200')


def register(expiry):
    result, _, _ = r.authenticated(contact=f'<{r.CONTACT}>', expiry=expiry)
    r.expect(result[0], 200, 'Alice registration')


def main():
    r.readiness()
    register(30)
    wait_marker('bob-call-ready', 30)
    denied('sip:unknown@sip.lab.invalid')
    denied('sip:bob@foreign.invalid')
    denied(identity='mallory')
    denied(port=5062)
    register(2)
    call()
    wait_marker('bob-call-done', 10)
    denied()  # The short-lived caller registration has expired.
    register(30)
    # Bob registered for 20 s before writing his readiness marker.
    remaining = 21 - (time.time() - (OUT / 'bob-call-ready').stat().st_mtime)
    if remaining > 0:
        time.sleep(remaining)
    denied()
    (OUT / 'alice-call-done').write_text('done\n', encoding='ascii')
    print('PASS Alice auth, denials, INVITE/ACK/BYE and expiry checks', flush=True)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (AssertionError, OSError, UnicodeError, ValueError) as exc:
        (OUT / 'alice-call-done').write_text('failed\n', encoding='ascii')
        print(f'FAIL Alice: {type(exc).__name__}', file=sys.stderr, flush=True)
        raise SystemExit(1)
