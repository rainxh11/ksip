"""Loopback-only desk-phone SIP wire gate; run in an isolated Linux container.

python3 -Bu lab/desk-phones/probe.py /tmp/ksip /fixtures/desk.wasm
The component must authorize Alice watching Bob and deny Alice watching Carol.
No packet bodies or synthetic credentials are printed.
"""
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cluster-sip'))
from wire import DOMAIN, Endpoint as SipEndpoint, addr, encode, field, token, values


class Endpoint(SipEndpoint):
    def send(self, server, method, uri, to, call, seq, extra=(), branch=None):
        # The received-UDP registrar never amplifies an unauthenticated packet.
        # Leave enough room for the challenge, received and rport parameters.
        if method == 'REGISTER':
            extra = [*extra, 'X-Lab-Padding: ' + 'p' * 256]
        return super().send(server, method, uri, to, call, seq, extra, branch)


HOST = '127.0.0.1'


def receive(sock, server, call, cseq, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(.01, deadline - time.monotonic()))
        raw, peer = sock.recvfrom(65535)
        assert peer == server, 'unexpected source'
        msg = raw.decode('ascii')
        if values(msg, 'Call-ID') == [call] and values(msg, 'CSeq') == [cseq]:
            return msg
    raise AssertionError('timed out waiting for correlated message')


def assert_no_delivery(sock, call, duration=1.2):
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        ready, _, _ = select.select([sock], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            return
        raw, _ = sock.recvfrom(65535)
        msg = raw.decode('ascii')
        assert values(msg, 'Call-ID') != [call], 'unexpected forwarding of rejected transaction'


def make_sub(phone, call, package, seq=1, target=None, to=None, expires=60, extra=(), contact=None):
    return encode([
        f'SUBSCRIBE {target or "sip:bob@" + DOMAIN} SIP/2.0',
        f'Via: SIP/2.0/UDP {addr(phone.sock.getsockname())};branch=z9hG4bK-{token()};rport',
        f'From: <{phone.aor}>;tag={call}', f'To: {to or "<sip:bob@" + DOMAIN + ">"}',
        f'Call-ID: {call}', f'CSeq: {seq} SUBSCRIBE', 'Max-Forwards: 70',
        f'Contact: <{contact or phone.contact}>', f'Event: {package}',
        f'Expires: {expires}', *extra,
    ])


def respond(sock, server, request, tag, contact, expires):
    to = field(request, 'To')
    if ';tag=' not in to:
        to += f';tag={tag}'
    sock.sendto(encode([
        'SIP/2.0 200 OK', *[f'Via: {v}' for v in values(request, 'Via')],
        *[f'Record-Route: {v}' for v in values(request, 'Record-Route')],
        f'From: {field(request, "From")}', f'To: {to}',
        f'Call-ID: {field(request, "Call-ID")}', f'CSeq: {field(request, "CSeq")}',
        f'Contact: <{contact}>', f'Expires: {expires}',
    ]), server)


def notify(sock, server, phone, call, package, tag, route, seq, state, *, from_tag=None, to_tag=None, call_override=None):
    if package == 'dialog':
        ctype = 'application/dialog-info+xml'
        body = '<?xml version="1.0"?><dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="1" state="full" entity="sip:bob@sip.lab.invalid"/>'
    else:
        ctype = 'application/pidf+xml'
        body = '<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" entity="sip:bob@sip.lab.invalid"><tuple id="desk"><status><basic>open</basic></status></tuple></presence>'
    lines = [f'NOTIFY {phone.contact} SIP/2.0',
             f'Via: SIP/2.0/UDP {addr(sock.getsockname())};branch=z9hG4bK-{token()};rport',
             f'From: <sip:bob@{DOMAIN}>;tag={from_tag or tag}',
             f'To: <{phone.aor}>;tag={to_tag or call}', f'Call-ID: {call_override or call}',
             f'CSeq: {seq} NOTIFY', 'Max-Forwards: 70', f'Route: {route}',
             f'Event: {package}', f'Subscription-State: {state}', f'Content-Type: {ctype}',
             f'Content-Length: {len(body.encode("ascii"))}', '', body]
    sock.sendto('\r\n'.join(lines).encode('ascii'), server)


def negative_sub(phone, server, event_sock, name, **kwargs):
    call = token()
    phone.sock.sendto(make_sub(phone, call, kwargs.pop('package', 'dialog'), **kwargs), server)
    assert_no_delivery(event_sock, call)
    print(f'PASS reject {name}', flush=True)


def scenario(phone, event, impostor, server, package):
    call, tag = token(), token()
    event_contact = f'sip:bob@{addr(event.getsockname())}'
    packet = make_sub(phone, call, package)
    phone.sock.sendto(packet, server)
    forwarded = receive(event, server, call, '1 SUBSCRIBE')
    assert forwarded.startswith(f'SUBSCRIBE sip:bob@{DOMAIN} SIP/2.0\r\n'), 'initial target changed'
    assert len(values(forwarded, 'Via')) == 2, 'missing proxy Via'
    assert field(forwarded, 'Contact') == f'<{phone.contact}>'
    assert values(forwarded, 'Via')[-1] == field(packet.decode(), 'Via'), 'original Via changed'
    route = f'<sip:{addr(server)};lr>'
    assert values(forwarded, 'Record-Route') == [route], 'missing proxy Record-Route'
    respond(event, server, forwarded, tag, event_contact, 60)
    result = receive(phone.sock, server, call, '1 SUBSCRIBE')
    assert result.startswith('SIP/2.0 200 '), 'subscription was not accepted'
    assert field(result, 'To').endswith(f';tag={tag}')
    assert field(result, 'Contact') == f'<{event_contact}>'
    assert values(result, 'Record-Route') == [route]
    phone.sock.sendto(packet, server)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE') == result, 'retransmission response differs'
    assert_no_delivery(event, call)

    for label, sender, changes in (
        ('spoofed source', impostor, {}),
        ('wrong provider tag', event, {'from_tag': token()}),
        ('wrong phone tag', event, {'to_tag': token()}),
        ('missing correlation', event, {'call_override': token()}),
    ):
        notify(sender, server, phone, call, package, tag, route, 10, 'active;expires=55', **changes)
        assert_no_delivery(phone.sock, changes.get('call_override', call))
        print(f'PASS reject {package} {label}', flush=True)

    def delivery(number, state):
        notify(event, server, phone, call, package, tag, route, number, state)
        request = receive(phone.sock, server, call, f'{number} NOTIFY')
        assert request.startswith(f'NOTIFY {phone.contact} SIP/2.0\r\n')
        assert field(request, 'Event') == package and field(request, 'Subscription-State') == state
        assert field(request, 'Content-Type') == ('application/dialog-info+xml' if package == 'dialog' else 'application/pidf+xml')
        phone.answer(server, request, '200 OK', call)
        response = receive(event, server, call, f'{number} NOTIFY')
        assert response.startswith('SIP/2.0 200 '), 'phone response did not reach event peer'

    phone.register(server)
    delivery(1, 'active;expires=55')
    for seq, expiry in ((2, 60), (3, 0)):
        update = make_sub(phone, call, package, seq=seq, target=event_contact,
                          to=f'<sip:bob@{DOMAIN}>;tag={tag}', expires=expiry,
                          extra=(f'Route: {route}',))
        phone.sock.sendto(update, server)
        forwarded = receive(event, server, call, f'{seq} SUBSCRIBE')
        assert forwarded.startswith(f'SUBSCRIBE {event_contact} SIP/2.0\r\n')
        assert field(forwarded, 'Expires') == str(expiry)
        respond(event, server, forwarded, tag, event_contact, expiry)
        assert receive(phone.sock, server, call, f'{seq} SUBSCRIBE').startswith('SIP/2.0 200 ')
    delivery(2, 'terminated;reason=timeout')
    print(f'PASS {package} subscribe, retransmit, notify, refresh and unsubscribe', flush=True)


def early_and_revoke(phone, event, server):
    call, tag = token(), token()
    contact = f'sip:bob@{addr(event.getsockname())}'
    route = f'<sip:{addr(server)};lr>'
    packet = make_sub(phone, call, 'dialog')
    phone.sock.sendto(packet, server)
    sent = receive(event, server, call, '1 SUBSCRIBE')
    notify(event, server, phone, call, 'dialog', tag, route, 1, 'pending;expires=50')
    incoming = receive(phone.sock, server, call, '1 NOTIFY')
    phone.answer(server, incoming, '200 OK', call)
    assert receive(event, server, call, '1 NOTIFY').startswith('SIP/2.0 200 ')
    respond(event, server, sent, tag, contact, 60)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 200 ')
    phone.register(server, expires=0)
    phone.register(server)
    notify(event, server, phone, call, 'dialog', tag, route, 2, 'active;expires=30')
    assert_no_delivery(phone.sock, call)
    phone.sock.sendto(packet, server)
    assert_no_delivery(phone.sock, call)
    assert_no_delivery(event, call)
    print('PASS early NOTIFY and no resurrection after unregister and re-register', flush=True)


def early_failure_and_revoke(phone, event, backup, server):
    route = f'<sip:{addr(server)};lr>'
    call, tag = token(), token()
    phone.sock.sendto(make_sub(phone, call, 'dialog'), server)
    sent = receive(event, server, call, '1 SUBSCRIBE')
    notify(event, server, phone, call, 'dialog', tag, route, 1, 'pending;expires=30')
    incoming = receive(phone.sock, server, call, '1 NOTIFY')
    phone.answer(server, incoming, '200 OK', call)
    receive(event, server, call, '1 NOTIFY')
    event.sendto(encode(['SIP/2.0 503 Failure', *[f'Via: {v}' for v in values(sent, 'Via')],
        f'From: {field(sent, "From")}', f'To: {field(sent, "To")};tag={tag}',
        f'Call-ID: {call}', 'CSeq: 1 SUBSCRIBE']), server)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 503 ')
    assert_no_delivery(backup, call)
    notify(event, server, phone, call, 'dialog', tag, route, 2, 'active;expires=30')
    assert_no_delivery(phone.sock, call)
    call = token()
    phone.sock.sendto(make_sub(phone, call, 'presence'), server)
    sent = receive(event, server, call, '1 SUBSCRIBE')
    phone.register(server, expires=0)
    event.sendto(encode(['SIP/2.0 503 Failure', *[f'Via: {v}' for v in values(sent, 'Via')],
        f'From: {field(sent, "From")}', f'To: {field(sent, "To")};tag={token()}',
        f'Call-ID: {call}', 'CSeq: 1 SUBSCRIBE']), server)
    assert_no_delivery(backup, call)
    phone.register(server)
    print('PASS early NOTIFY and unregistration prevent failover', flush=True)


def provisional_case(phone, event, backup, server):
    call, tag = token(), token()
    phone.sock.sendto(make_sub(phone, call, 'dialog'), server)
    sent = receive(event, server, call, '1 SUBSCRIBE')
    common = [*[f'Via: {v}' for v in values(sent, 'Via')],
        f'From: {field(sent, "From")}', f'To: {field(sent, "To")};tag={tag}',
        f'Call-ID: {call}', 'CSeq: 1 SUBSCRIBE']
    event.sendto(encode(['SIP/2.0 180 Ringing', *common]), server)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 180 ')
    assert_no_delivery(backup, call, 16.5)
    event.sendto(encode(['SIP/2.0 503 Failure', *common]), server)
    alternate = receive(backup, server, call, '1 SUBSCRIBE')
    respond(backup, server, alternate, token(), f'sip:bob@{addr(backup.getsockname())}', 60)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 200 ')
    print('PASS provisional stops silence retry but final failure retries', flush=True)


def timeout_case(phone, event, backup, server):
    call = token()
    phone.register(server, expires=90)
    phone.sock.sendto(make_sub(phone, call, 'dialog'), server)
    first = receive(event, server, call, '1 SUBSCRIBE')
    alternate = receive(backup, server, call, '1 SUBSCRIBE', timeout=20)
    assert values(first, 'Via')[0] != values(alternate, 'Via')[0]
    respond(backup, server, alternate, token(), f'sip:bob@{addr(backup.getsockname())}', 60)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE', timeout=3).startswith('SIP/2.0 200 ')
    print('PASS silent primary switches to successful backup', flush=True)
    call = token()
    packet = make_sub(phone, call, 'presence')
    phone.sock.sendto(packet, server)
    first = receive(event, server, call, '1 SUBSCRIBE')
    alternate = receive(backup, server, call, '1 SUBSCRIBE', timeout=20)
    assert values(first, 'Via')[0] != values(alternate, 'Via')[0], 'alternate reused branch'
    expired = receive(phone.sock, server, call, '1 SUBSCRIBE', timeout=20)
    assert expired.startswith('SIP/2.0 408 '), 'missing timeout response'
    repeats = 0
    while select.select([event], [], [], 0)[0]:
        assert receive(event, server, call, '1 SUBSCRIBE') == first, 'branch changed on retry'
        repeats += 1
    assert 1 <= repeats <= 12, 'unexpected request retry count'
    phone.sock.sendto(packet, server)
    assert receive(phone.sock, server, call, '1 SUBSCRIBE') == expired
    assert_no_delivery(event, call)
    print(f'PASS notifier timeout, {repeats} identical repeats and cached 408', flush=True)


def failover_cases(phone, event, backup, server, package):
    route = f'<sip:{addr(server)};lr>'
    for status in (408, 500, 503, 403):
        call, tag = token(), token()
        phone.sock.sendto(make_sub(phone, call, package), server)
        first = receive(event, server, call, '1 SUBSCRIBE')
        event.sendto(encode([f'SIP/2.0 {status} Failure', *[f'Via: {v}' for v in values(first, 'Via')],
            f'From: {field(first, "From")}', f'To: {field(first, "To")};tag={tag}',
            f'Call-ID: {call}', 'CSeq: 1 SUBSCRIBE']), server)
        if status == 403:
            assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 403 ')
            assert_no_delivery(backup, call)
            continue
        second = receive(backup, server, call, '1 SUBSCRIBE')
        assert values(first, 'Via')[0] != values(second, 'Via')[0]
        # Late successful response and NOTIFY from the primary cannot steal the watch.
        respond(event, server, first, tag, f'sip:bob@{addr(event.getsockname())}', 60)
        notify(event, server, phone, call, package, tag, route, 1, 'active;expires=55')
        assert_no_delivery(phone.sock, call, .3)
        backup_tag = token()
        contact = f'sip:bob@{addr(backup.getsockname())}'
        respond(backup, server, second, backup_tag, contact, 60)
        assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 200 ')
        notify(backup, server, phone, call, package, backup_tag, route, 1, 'active;expires=55')
        incoming = receive(phone.sock, server, call, '1 NOTIFY')
        phone.answer(server, incoming, '200 OK', call)
        receive(backup, server, call, '1 NOTIFY')
        update = make_sub(phone, call, package, seq=2, target=contact,
            to=f'<sip:bob@{DOMAIN}>;tag={backup_tag}', extra=(f'Route: {route}',))
        phone.sock.sendto(update, server)
        refreshed = receive(backup, server, call, '2 SUBSCRIBE')
        backup.sendto(encode(['SIP/2.0 503 Failure', *[f'Via: {v}' for v in values(refreshed, 'Via')],
            f'From: {field(refreshed, "From")}', f'To: {field(refreshed, "To")}',
            f'Call-ID: {call}', 'CSeq: 2 SUBSCRIBE']), server)
        assert receive(phone.sock, server, call, '2 SUBSCRIBE').startswith('SIP/2.0 503 ')
        assert_no_delivery(event, call, .3)
    print(f'PASS {package} retry statuses, 403, stale primary, pinned refresh', flush=True)


def main():
    if not __debug__ or len(sys.argv) != 3 or sys.platform != 'linux':
        raise SystemExit('usage: python3 -Bu probe.py KSIP_BINARY DESK_COMPONENT (Linux, assertions enabled)')
    assert Path('/.dockerenv').is_file() and set(os.listdir('/sys/class/net')) == {'lo'}
    binary, component = (str(Path(p).resolve(strict=True)) for p in sys.argv[1:])
    os.umask(0o077)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='ksip-desk-')))
        alice, bob, carol = (Endpoint(stack, name) for name in ('alice', 'bob', 'carol'))
        stranger = Endpoint(stack, 'alice')
        event = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        event.bind((HOST, 0))
        backup = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        backup.bind((HOST, 0))
        impostor = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        impostor.bind((HOST, 0))
        reservation = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        reservation.bind((HOST, 0))
        server = reservation.getsockname()
        reservation.close()
        (root / 'users.ha1').write_text(''.join(p.credentials() for p in (alice, bob, carol)), encoding='ascii')
        shutil.copyfile(component, root / 'router.wasm')
        config = root / 'server.toml'
        config.write_text(f'''[server]
listen = "{addr(server)}"
workers = 2
queue_capacity = 16
[routing]
component = "router.wasm"
{"profile = 'csharp-desk'" if os.getenv("KSIP_TEST_CSHARP_DESK") == "1" else ""}
allow_edits = false
[application]
domain = "{DOMAIN}"
[registrar]
advertised = "{addr(server)}"
credentials = "users.ha1"
nonce_ttl_seconds = 30
received_udp = true
event_peer = "{addr(event.getsockname())}"
backup_event_peer = "{addr(backup.getsockname())}"
''', encoding='ascii')
        with subprocess.Popen([binary, '--config', str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                deadline = time.monotonic() + 20
                while True:
                    assert process.poll() is None, 'KSIP exited during startup'
                    try:
                        alice.register(server, challenge_timeout=.3)
                        break
                    except TimeoutError:
                        assert time.monotonic() < deadline, 'KSIP startup timeout'
                bob.register(server)
                carol.register(server)
                negative_sub(stranger, server, event, 'unregistered/wrong source port', contact=alice.contact)
                negative_sub(alice, server, event, 'foreign domain', target='sip:bob@foreign.invalid')
                negative_sub(alice, server, event, 'unsupported package', package='unsupported')
                negative_sub(alice, server, event, 'feature event disabled', package='as-feature-event')
                negative_sub(alice, server, event, 'guest authorization',
                             target=f'sip:carol@{DOMAIN}', to=f'<sip:carol@{DOMAIN}>')
                negative_sub(alice, server, event, 'forged trust header', extra=('X-Trusted: true',))
                for package in ('dialog', 'presence'):
                    scenario(alice, event, impostor, server, package)
                    failover_cases(alice, event, backup, server, package)
                early_and_revoke(alice, event, server)
                early_failure_and_revoke(alice, event, backup, server)
                provisional_case(alice, event, backup, server)
                timeout_case(alice, event, backup, server)
                alice.register(server, expires=0)
                negative_sub(alice, server, event, 'unregister revokes access')

                # Model port translation with a live listener at the advertised
                # Contact. No packets may be copied there, even on failover.
                decoy = Endpoint(stack, 'alice')
                original = alice.contact
                alice.contact = decoy.contact
                alice.register(server)
                negative_sub(decoy, server, event, 'advertised port is not the registered flow')
                negative_sub(alice, server, event, 'unregistered Contact on valid flow', contact=original)
                for package in ('dialog', 'presence'):
                    scenario(alice, event, impostor, server, package)
                    failover_cases(alice, event, backup, server, package)
                early_and_revoke(alice, event, server)
                alice.register(server, expires=0)
                assert not select.select([decoy.sock], [], [], .25)[0], 'traffic leaked to Contact port'
                print('PASS received flow used for both packages and both providers', flush=True)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == '__main__':
    main()
