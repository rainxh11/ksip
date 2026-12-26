"""Exercise authenticated rebinding and the existing registered-call scenario."""
import importlib.util
import socket
import sys
import common
import register as r

spec = importlib.util.spec_from_file_location('nat_call_alice', '/suite/call-alice.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
original_make = a.make_request

def nat_make(method, uri, **kwargs):
    packet, call_id = original_make(method, uri, **kwargs)
    identity = kwargs.get('identity', 'alice')
    port = kwargs.get('peer_port', 5061)
    before = f'Contact: <sip:{identity}@{r.IP}:{port}>'.encode()
    after = f'Contact: <sip:{identity}@10.77.0.20:5061>'.encode()
    return packet.replace(before, after), call_id

a.make_request = nat_make

def preflight():
    r.readiness()
    contact = f'<{r.CONTACT}>'
    (status, text, raw), old_packet, _ = r.authenticated(contact=contact, expiry=30)
    r.expect(status, 200, 'first binding')
    assert len(raw) <= len(old_packet)
    assert 'received=172.29.85.20' in (r.field(text, 'Via') or '')
    assert 'rport=5061' in (r.field(text, 'Via') or '')
    no_rport = r.message(r.next_seq(), r.branch(), contact=contact, expiry=30).replace(b';rport\r\n', b'\r\n')
    assert r.exchange(no_rport)[0] == 403
    wrong_user = r.message(r.next_seq(), r.branch(), contact=contact, expiry=30, identity='bob')
    assert r.exchange(wrong_user)[0] == 403
    fields = r.challenge()
    bad = r.message(r.next_seq(), r.branch(), contact=contact, expiry=30, auth=r.authorization(fields, password='invalid-synthetic'))
    assert r.exchange(bad)[0] == 403
    old = r.SOCK
    rebound = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rebound.bind((r.IP, 5063))
    rebound.settimeout(2)
    try:
        r.SOCK = rebound
        assert r.exchange(old_packet)[0] == 403
        (status, text, raw), new_packet, _ = r.authenticated(contact=contact, expiry=30)
        r.expect(status, 200, 'rebound binding')
        assert len(raw) <= len(new_packet)
        assert 'rport=5063' in (r.field(text, 'Via') or '')
        r.SOCK = old
        assert r.exchange(old_packet)[0] == 403
        a.denied(expected=403, forbid_trying=True)
        result, _, _ = r.authenticated(contact=contact, expiry=30)
        r.expect(result[0], 200, 'fresh authorized return')
    finally:
        r.SOCK = old
        rebound.close()
    print('PASS received tuple, no amplification, missing rport, identity, bad auth, rebind and stale replay', flush=True)

try:
    preflight()
    raise SystemExit(a.main())
except (AssertionError, OSError, UnicodeError, ValueError) as exc:
    print(f'FAIL received UDP lab: {type(exc).__name__}', file=sys.stderr, flush=True)
    raise SystemExit(1)
