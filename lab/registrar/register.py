"""Synthetic SHA-256 Digest registration checks. Never logs credentials or packets."""
import hashlib
import json
import os
import re
import secrets
import socket
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.request import parse_http_list, parse_keqv_list

USER = os.environ['LAB_USER']
IP = os.environ['LAB_IP']
assert (USER, IP) in (('alice', '172.29.85.20'), ('bob', '172.29.85.21'))
PASSWORD = Path(f'/lab/{USER}.password').read_text(encoding='ascii').strip()
REALM = 'sip.lab.invalid'
URI = f'sip:{REALM}'
CONTACT = f'sip:{USER}@{IP}:5061'
SERVER = ('172.29.85.10', 5060)
CALL_ID = f'{USER}-registration@lab.invalid'
OUT = Path('/artifacts')
OUT.mkdir(parents=True, exist_ok=True)
RESULTS = []
SEQUENCE = 0
SOCK = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
SOCK.bind((IP, 5061))
SOCK.settimeout(2)


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def field(packet, name):
    match = re.search(rf'(?im)^{re.escape(name)}\s*:\s*([^\r\n]+)', packet)
    return match.group(1).strip() if match else None


def message(seq, branch, *, auth=None, contact=None, expiry=None, identity=None):
    target = identity or USER
    extra = ''
    if contact is not None:
        extra += f'Contact: {contact}\r\n'
    if expiry is not None:
        extra += f'Expires: {expiry}\r\n'
    if auth is not None:
        extra += f'Authorization: {auth}\r\n'
    return (f'REGISTER {URI} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {IP}:5061;branch={branch};rport\r\n'
            f'From: <sip:{USER}@{REALM}>;tag={USER}-lab\r\n'
            f'To: <sip:{target}@{REALM}>\r\nCall-ID: {CALL_ID}\r\n'
            f'CSeq: {seq} REGISTER\r\nMax-Forwards: 70\r\n{extra}'
            'Content-Length: 0\r\n\r\n').encode()


def branch():
    return 'z9hG4bK-lab-' + secrets.token_hex(12)


def next_seq():
    global SEQUENCE
    SEQUENCE += 1
    return SEQUENCE


def exchange(packet):
    SOCK.sendto(packet, SERVER)
    raw, source = SOCK.recvfrom(65535)
    assert source == SERVER, 'unexpected response source'
    text = raw.decode('ascii')
    match = re.match(r'SIP/2\.0 (\d{3}) ', text)
    assert match, 'malformed SIP response'
    return int(match.group(1)), text, raw


def challenge():
    status, text, _ = exchange(message(next_seq(), branch(), contact=f'<{CONTACT}>', expiry=30))
    assert status == 401, 'missing authentication must yield 401'
    value = field(text, 'WWW-Authenticate')
    assert value and value.lower().startswith('digest '), 'missing Digest challenge'
    fields = parse_keqv_list(parse_http_list(value[7:]))
    assert fields.get('realm') == REALM, 'unexpected realm'
    assert fields.get('algorithm', '').lower() == 'sha-256', 'unexpected digest algorithm'
    assert 'auth' in fields.get('qop', '').split(','), 'qop auth not offered'
    assert fields.get('nonce'), 'missing nonce'
    return fields


def authorization(fields, password=PASSWORD):
    nonce = fields['nonce']
    nc = '00000001'
    cnonce = secrets.token_hex(16)
    ha1 = digest(f'{USER}:{REALM}:{password}')
    ha2 = digest(f'REGISTER:{URI}')
    result = digest(f'{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}')
    value = (f'Digest username="{USER}", realm="{REALM}", nonce="{nonce}", '
             f'uri="{URI}", response="{result}", algorithm=SHA-256, '
             f'qop=auth, nc={nc}, cnonce="{cnonce}"')
    if 'opaque' in fields:
        value += f', opaque="{fields["opaque"]}"'
    return value


def authenticated(*, contact=None, expiry=None, identity=None, seq=None):
    fields = challenge()
    auth = authorization(fields)
    sequence = next_seq() if seq is None else seq
    request = message(sequence, branch(), auth=auth, contact=contact, expiry=expiry, identity=identity)
    return exchange(request), request, auth


def expect(status, wanted, label):
    assert status == wanted, f'{label}: expected {wanted}, got {status}'


def case(name, operation):
    started = time.monotonic()
    error = None
    try:
        operation()
    except Exception as exc:
        # Only fixed assertions are used; never serialize request/response data.
        error = f'AssertionError: {exc}' if isinstance(exc, AssertionError) else type(exc).__name__
        print(f'FAIL {USER}/{name}: {error}', flush=True)
    else:
        print(f'PASS {USER}/{name}', flush=True)
    RESULTS.append({'name': name, 'seconds': round(time.monotonic() - started, 3), 'error': error})
    return error is None


def readiness():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            status, _, _ = exchange(message(next_seq(), branch(), contact=f'<{CONTACT}>', expiry=30))
            if status == 401:
                return
        except (TimeoutError, OSError):
            pass
    raise AssertionError('registrar not ready within 30 seconds')


BASELINE = {}


def registration_and_retransmission():
    result, packet, auth = authenticated(contact=f'<{CONTACT}>', expiry=30)
    status, _, first = result
    expect(status, 200, 'valid registration')
    status, _, second = exchange(packet)
    expect(status, 200, 'identical retransmission')
    assert first == second, 'retransmission did not return cached response'
    BASELINE['auth'] = auth


def replay():
    status, _, _ = exchange(message(next_seq(), branch(), auth=BASELINE['auth'], contact=f'<{CONTACT}>', expiry=30))
    expect(status, 403, 'new-transaction nonce replay')


def wrong_password():
    fields = challenge()
    status, _, _ = exchange(message(next_seq(), branch(), auth=authorization(fields, PASSWORD + '!'), contact=f'<{CONTACT}>', expiry=30))
    expect(status, 403, 'invalid credentials')


def identity_mismatch():
    other = 'bob' if USER == 'alice' else 'alice'
    result, _, _ = authenticated(contact=f'<{CONTACT}>', expiry=30, identity=other)
    expect(result[0], 403, 'identity mismatch')


def spoofed_contact():
    spoof = f'<sip:{USER}@172.29.85.99:5061>'
    result, _, _ = authenticated(contact=spoof, expiry=30)
    expect(result[0], 403, 'spoofed contact')


def stale_sequence():
    result, _, _ = authenticated(contact=f'<{CONTACT}>', expiry=30, seq=1)
    expect(result[0], 500, 'stale CSeq')


def query(expected_contact):
    result, _, _ = authenticated()
    status, text, _ = result
    expect(status, 200, 'binding query')
    found = CONTACT.lower() in text.lower()
    assert found == expected_contact, 'unexpected binding presence'


def short_expiry():
    result, _, _ = authenticated(contact=f'<{CONTACT}>', expiry=2)
    expect(result[0], 200, 'short registration')
    time.sleep(3.2)
    query(False)


def nonce_expiry():
    fields = challenge()
    time.sleep(4)
    status, _, _ = exchange(message(next_seq(), branch(), auth=authorization(fields), contact=f'<{CONTACT}>', expiry=30))
    expect(status, 403, 'expired nonce')


def wildcard_removal():
    result, _, _ = authenticated(contact=f'<{CONTACT}>', expiry=30)
    expect(result[0], 200, 'registration before wildcard removal')
    result, _, _ = authenticated(contact='*', expiry=0)
    expect(result[0], 200, 'wildcard removal')
    query(False)


def main():
    ready = case('readiness', readiness)
    for name, fn in [
        ('registration-and-retransmission', registration_and_retransmission),
        ('binding-query', lambda: query(True)),
        ('nonce-replay', replay),
        ('bad-password', wrong_password),
        ('identity-mismatch', identity_mismatch),
        ('spoofed-contact', spoofed_contact),
        ('stale-cseq', stale_sequence),
        ('contact-expiry', short_expiry),
        ('nonce-expiry', nonce_expiry),
        ('wildcard-unregister', wildcard_removal),
    ]:
        if not ready:
            break
        case(name, fn)
    failures = sum(item['error'] is not None for item in RESULTS)
    suite = ET.Element('testsuite', name=f'ksip-registrar-{USER}', tests=str(len(RESULTS)), failures=str(failures))
    for item in RESULTS:
        node = ET.SubElement(suite, 'testcase', name=item['name'], time=str(item['seconds']))
        if item['error']:
            ET.SubElement(node, 'failure', message='assertion failed').text = item['error']
    ET.ElementTree(suite).write(OUT / f'{USER}.xml', encoding='utf-8', xml_declaration=True)
    (OUT / f'{USER}.json').write_text(json.dumps(RESULTS, indent=2) + '\n', encoding='utf-8')
    print(f'RESULT user={USER} tests={len(RESULTS)} failures={failures}', flush=True)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())


