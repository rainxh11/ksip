"""Real UDP transactions against the isolated reference; no wire data logged."""
import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, '/lab/desk-phones')
from probe import Endpoint, DOMAIN, assert_no_delivery, field, make_sub, notify, receive, respond, token


def main():
    assert __debug__ and Path('/.dockerenv').is_file()
    assert set(os.listdir('/sys/class/net')) == {'lo'}
    server = ('127.0.0.1', 5060)
    with ExitStack() as stack:
        phone = Endpoint(stack, 'alice')
        stranger = Endpoint(stack, 'alice')
        event = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        event.bind(('127.0.0.1', 0))
        impostor = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        impostor.bind(('127.0.0.1', 0))
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='desk-reference-')))
        cfg = Path('/fixture/kamailio.cfg').read_text(encoding='ascii')
        cfg = cfg.replace('@PHONE@', str(phone.sock.getsockname()[1]))
        cfg = cfg.replace('@EVENT@', str(event.getsockname()[1]))
        cfg = cfg.replace('@PASSWORD@', phone.password)
        config = root / 'kamailio.cfg'
        config.write_text(cfg, encoding='ascii')
        with subprocess.Popen(['kamailio', '-DD', '-E', '-f', str(config)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                time.sleep(.5)
                if process.poll() is not None:
                    raise RuntimeError('Kamailio failed to start: ' + process.stderr.read().decode(errors='replace'))

                def reject(sender, name, **kw):
                    call = token()
                    sender.sock.sendto(make_sub(sender, call, kw.pop('package', 'dialog'), **kw), server)
                    reply = receive(sender.sock, server, call, '1 SUBSCRIBE')
                    assert reply.startswith('SIP/2.0 403 '), name
                    assert_no_delivery(event, call, .1)
                    print('PASS reject ' + name, flush=True)

                reject(phone, 'unregistered')
                password = phone.password
                phone.password = token()
                phone.register(server, expected=401)
                phone.password = password
                print('PASS reject incorrect digest', flush=True)
                phone.register(server)
                reject(stranger, 'wrong source port', contact=phone.contact)
                reject(phone, 'foreign domain', target='sip:bob@foreign.invalid')
                reject(phone, 'unauthorized target', target=f'sip:carol@{DOMAIN}', to=f'<sip:carol@{DOMAIN}>')
                reject(phone, 'unsupported package', package='unsupported')
                reject(phone, 'feature event disabled', package='as-feature-event')
                reject(phone, 'forged trust header', extra=('X-Trusted: true',))
                for package in ('dialog', 'presence'):
                    call = token()
                    packet = make_sub(phone, call, package)
                    phone.sock.sendto(packet, server)
                    forwarded = receive(event, server, call, '1 SUBSCRIBE')
                    assert forwarded.startswith(f'SUBSCRIBE sip:bob@{DOMAIN} SIP/2.0\r\n')
                    assert field(forwarded, 'Event') == package
                    tag = token()
                    contact = f'sip:bob@127.0.0.1:{event.getsockname()[1]}'
                    route = '<sip:127.0.0.1:5060;lr>'
                    respond(event, server, forwarded, tag, contact, 60)
                    reply = receive(phone.sock, server, call, '1 SUBSCRIBE')
                    assert reply.startswith('SIP/2.0 200 ')
                    phone.sock.sendto(packet, server)
                    assert receive(phone.sock, server, call, '1 SUBSCRIBE') == reply
                    assert_no_delivery(event, call, .2)
                    print('PASS ' + package + ' initial transaction and retransmission', flush=True)
                    for label, sender, changes in (
                        ('source', impostor, {}), ('provider tag', event, {'from_tag': token()}),
                        ('phone tag', event, {'to_tag': token()}), ('call id', event, {'call_override': token()}),
                    ):
                        notify(sender, server, phone, call, package, tag, route, 10, 'active;expires=55', **changes)
                        assert_no_delivery(phone.sock, changes.get('call_override', call), .1)
                        print('PASS reject ' + package + ' ' + label, flush=True)
                    phone.register(server)
                    for number, state in ((1, 'active;expires=55'), (2, 'terminated;reason=timeout')):
                        if number == 2:
                            for seq, expiry in ((2, 60), (3, 0)):
                                update = make_sub(phone, call, package, seq=seq, target=contact,
                                                  to=f'<sip:bob@{DOMAIN}>;tag={tag}', expires=expiry,
                                                  extra=(f'Route: {route}',))
                                phone.sock.sendto(update, server)
                                forwarded = receive(event, server, call, f'{seq} SUBSCRIBE')
                                assert field(forwarded, 'Expires') == str(expiry)
                                respond(event, server, forwarded, tag, contact, expiry)
                                assert receive(phone.sock, server, call, f'{seq} SUBSCRIBE').startswith('SIP/2.0 200 ')
                        notify(event, server, phone, call, package, tag, route, number, state)
                        request = receive(phone.sock, server, call, f'{number} NOTIFY')
                        assert field(request, 'Subscription-State') == state and field(request, 'Event') == package
                        phone.answer(server, request, '200 OK', call)
                        assert receive(event, server, call, f'{number} NOTIFY').startswith('SIP/2.0 200 ')
                    notify(event, server, phone, call, package, tag, route, 3, 'active;expires=30')
                    assert_no_delivery(phone.sock, call, .2)
                    print('PASS ' + package + ' notify, refresh, unsubscribe and termination fence', flush=True)
                call, tag = token(), token()
                packet = make_sub(phone, call, 'dialog')
                phone.sock.sendto(packet, server)
                forwarded = receive(event, server, call, '1 SUBSCRIBE')
                route = '<sip:127.0.0.1:5060;lr>'
                notify(event, server, phone, call, 'dialog', tag, route, 1, 'pending;expires=50')
                request = receive(phone.sock, server, call, '1 NOTIFY')
                phone.answer(server, request, '200 OK', call)
                assert receive(event, server, call, '1 NOTIFY').startswith('SIP/2.0 200 ')
                contact = f'sip:bob@127.0.0.1:{event.getsockname()[1]}'
                respond(event, server, forwarded, tag, contact, 60)
                assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 200 ')
                print('PASS early notify', flush=True)
                phone.register(server, expires=0)
                reject(phone, 'unregister revokes access')
                phone.register(server)
                notify(event, server, phone, call, 'dialog', tag, route, 2, 'active;expires=30')
                assert_no_delivery(phone.sock, call, .2)
                assert receive(event, server, call, '2 NOTIFY').startswith('SIP/2.0 403 ')
                phone.sock.sendto(packet, server)
                assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 403 ')
                assert_no_delivery(event, call, .2)
                print('PASS unregister and re-register fence old notify and cached subscribe', flush=True)
                call, tag = token(), token()
                packet = make_sub(phone, call, 'presence', expires=2)
                phone.sock.sendto(packet, server)
                forwarded = receive(event, server, call, '1 SUBSCRIBE')
                respond(event, server, forwarded, tag, contact, 2)
                assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 200 ')
                time.sleep(2.2)
                notify(event, server, phone, call, 'presence', tag, route, 1, 'active;expires=30')
                assert_no_delivery(phone.sock, call, .2)
                assert receive(event, server, call, '1 NOTIFY').startswith('SIP/2.0 403 ')
                phone.sock.sendto(packet, server)
                assert receive(phone.sock, server, call, '1 SUBSCRIBE').startswith('SIP/2.0 403 ')
                assert_no_delivery(event, call, .2)
                print('PASS subscription expiry fences notify and cached subscribe', flush=True)
                call = token()
                packet = make_sub(phone, call, 'presence')
                phone.sock.sendto(packet, server)
                receive(event, server, call, '1 SUBSCRIBE')
                assert receive(phone.sock, server, call, '1 SUBSCRIBE', timeout=6).startswith('SIP/2.0 408 ')
                print('PASS event peer timeout', flush=True)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == '__main__':
    main()
