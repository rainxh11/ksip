"""Real parallel Asterisk early dialogs with overlapping same-CSeq PRACKs."""
import json
import os
import re
import select
import socket
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path


OUT = Path('/artifacts')
KSIP = ('172.29.108.10', 5060)
PEERS = {'A': '172.29.108.11', 'B': '172.29.108.12'}
SOURCE = ('172.29.108.20', 5061)
URI = 'sip:111@sip.lab.invalid'
FROM = '<sip:caller@sip.lab.invalid>;tag=prack-fork-caller'
TRACE = []
RESULTS = []
DETAILS = {}


def fields(text, name):
    return [line.split(':', 1)[1].strip() for line in text.split('\r\n')[1:]
            if line.lower().startswith(name.lower() + ':')]


def field(text, name):
    found = fields(text, name)
    assert len(found) == 1, (name, found)
    return found[0]


def record(direction, text):
    assert len(TRACE) < 512, 'SIP trace packet bound exceeded'
    TRACE.append(dict(direction=direction, seconds=time.monotonic(), sip=text))


def save_trace():
    (OUT / 'sip-trace.json').write_text(json.dumps(TRACE, indent=2) + '\n', encoding='utf-8')


def send_batch(sock, packets):
    # Send both early-dialog PRACKs before recording or reading either response.
    for packet in packets:
        sock.sendto(packet, KSIP)
    for packet in packets:
        record('caller-to-ksip', packet.decode('ascii'))
    save_trace()


def receive(sock, deadline):
    remaining = deadline - time.monotonic()
    # This wakeup may be a retransmit timer. The enclosing loop owns
    # the overall call deadline and the maximum number of packets.
    if remaining <= 0 or not select.select([sock], [], [], remaining)[0]:
        return None
    packet, peer = sock.recvfrom(16385)
    assert peer == KSIP and len(packet) <= 16384, (peer, len(packet))
    head, body = packet.split(b'\r\n\r\n', 1)
    text = head.decode('ascii')
    assert len(text.split('\r\n')) <= 128, 'response header bound exceeded'
    assert int(field(text, 'Content-Length')) == len(body), 'response framing changed'
    record('ksip-to-caller', packet.decode('ascii'))
    save_trace()
    return text


def request(method, call, branch, cseq, to='<sip:111@sip.lab.invalid>', uri=URI,
            routes=(), extra='', body=''):
    route_headers = ''.join(f'Route: {route}\r\n' for route in routes)
    content_type = 'Content-Type: application/sdp\r\n' if body else ''
    return (f'{method} {uri} SIP/2.0\r\n'
            f'Via: SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};branch={branch};rport\r\n'
            f'From: {FROM}\r\nTo: {to}\r\nCall-ID: {call}\r\nCSeq: {cseq} {method}\r\n'
            f'Contact: <sip:caller@{SOURCE[0]}:{SOURCE[1]}>\r\n'
            f'{route_headers}Max-Forwards: 70\r\n{extra}{content_type}'
            f'Content-Length: {len(body.encode())}\r\n\r\n{body}').encode('ascii')


def correlated(text, call, method, cseq, branch, to=None):
    assert text.startswith('SIP/2.0 '), text
    assert field(text, 'Call-ID') == call, text
    assert field(text, 'CSeq') == f'{cseq} {method}', text
    assert field(text, 'From') == FROM, text
    via = field(text, 'Via')
    assert via.startswith(f'SIP/2.0/UDP {SOURCE[0]}:{SOURCE[1]};'), via
    assert re.search(r'(?:^|;)branch=' + re.escape(branch) + r'(?:;|$)', via), via
    if to is not None:
        assert field(text, 'To') == to, text
    assert not fields(text, 'Route'), text
    return int(text.split(' ', 2)[1])


def dialog(text):
    to = field(text, 'To')
    assert re.fullmatch(r'<sip:111@sip\.lab\.invalid>;tag=[^;\s]+', to), to
    contact = re.fullmatch(r'<(sip:[^>]+)>(?:;[^\r\n]*)?', field(text, 'Contact'))
    assert contact, fields(text, 'Contact')
    matching = [name for name, ip in PEERS.items()
                if re.fullmatch(r'sip:(?:[^@;:]+@)?' + re.escape(ip) +
                                r':5060(?:;[^\s<>]*)?', contact.group(1))]
    assert len(matching) == 1, ('unexpected real peer Contact', contact.group(1))
    routes = [value.strip() for line in fields(text, 'Record-Route') for value in line.split(',')]
    assert len(routes) == 1, ('expected sole learned UDP Record-Route', routes)
    assert re.fullmatch(r'<sip:' + re.escape(KSIP[0]) + r':5060;(?:transport=udp;)?lr>', routes[0]), routes
    return dict(peer=matching[0], to=to, uri=contact.group(1), routes=list(reversed(routes)))


def ready(sock):
    deadline = time.monotonic() + 15
    for name in ('a', 'b'):
        capture = OUT / f'{name}.pcap'
        while not capture.exists() or capture.stat().st_size < 24:
            assert time.monotonic() < deadline, f'{name} capture readiness deadline'
            time.sleep(.1)
    deadline = time.monotonic() + 30
    call = 'prack-fork-health-' + uuid.uuid4().hex
    packet = request('OPTIONS', call, 'z9hG4bK-' + call, 1, uri='sip:health@localhost')
    for _ in range(120):
        assert time.monotonic() < deadline, 'KSIP health readiness deadline'
        send_batch(sock, [packet])
        response = receive(sock, min(deadline, time.monotonic() + .25))
        if response is not None:
            assert field(response, 'Call-ID') == call and response.startswith('SIP/2.0 200 '), response
            return
    raise AssertionError('KSIP health packet bound exceeded')


def publish_details(early, **values):
    DETAILS.update(values)
    DETAILS['early_dialogs'] = {name: {key: value for key, value in item.items() if key != 'packet'}
                                for name, item in early.items()}
    (OUT / 'details.json').write_text(json.dumps(DETAILS, indent=2) + '\n', encoding='utf-8')


def fork_call(sock, winner):
    call = 'ksip-real-prack-fork-' + uuid.uuid4().hex
    branch = 'z9hG4bK-' + call
    offer = (f'v=0\r\no=prackfork 1 1 IN IP4 {SOURCE[0]}\r\ns=KSIP forked 100rel signaling\r\n'
             f'c=IN IP4 {SOURCE[0]}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0\r\n'
             'a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n')
    invite = request('INVITE', call, branch, 1,
                     extra='Supported: 100rel\r\nRequire: 100rel\r\n', body=offer)
    pending = {'invite': dict(packet=invite, next_send=time.monotonic(), interval=.5)}
    early = {}
    details_order = []
    pracks_started = marker_written = False
    deadline = time.monotonic() + 25
    final = None
    publish_details(early, call_id=call, winner=winner, caller_from=FROM,
                    invite_branch=branch, media_verified=False)
    for _ in range(192):
        now = time.monotonic()
        assert now < deadline, 'forked INVITE/PRACK deadline expired'
        due = [item for item in pending.values() if item['next_send'] <= now]
        if due:
            send_batch(sock, [item['packet'] for item in due])
            for item in due:
                item['next_send'] = time.monotonic() + item['interval']
                item['interval'] = min(item['interval'] * 2, 4)
        wake = min([deadline] + [item['next_send'] for item in pending.values()])
        response = receive(sock, wake)
        if response is None:
            continue
        if field(response, 'Call-ID') != call:
            assert field(response, 'Call-ID').startswith('prack-fork-health-'), response
            continue
        cseq = field(response, 'CSeq')
        if cseq == '2 PRACK':
            matches = [item for item in early.values() if item['to'] == field(response, 'To')]
            assert len(matches) == 1 and pracks_started, ('unknown PRACK dialog', response)
            item = matches[0]
            status = correlated(response, call, 'PRACK', 2, item['branch'], item['to'])
            assert status in (100, 200), response
            if status == 200:
                if not item['prack_ok']:
                    details_order.append(f'200 PRACK {item["peer"]}')
                item['prack_ok'] = True
                pending.pop(item['peer'], None)
                publish_details(early, order=details_order)
                if all(value['prack_ok'] for value in early.values()) and not marker_written:
                    temporary = OUT / 'both-pracked.tmp'
                    temporary.write_text(json.dumps(dict(call_id=call, early_dialogs=DETAILS['early_dialogs'])),
                                         encoding='utf-8')
                    temporary.replace(OUT / 'both-pracked.json')
                    marker_written = True
            continue
        status = correlated(response, call, 'INVITE', 1, branch)
        if status == 100:
            pending.pop('invite', None)
            continue
        if status in (180, 183):
            pending.pop('invite', None)
            assert '100rel' in [token.strip().lower() for value in fields(response, 'Require')
                                for token in value.split(',')], response
            rseq = field(response, 'RSeq')
            assert rseq.isdigit() and 0 < int(rseq) < 2 ** 31, rseq
            learned = dialog(response)
            name = learned['peer']
            if name not in early:
                assert learned['to'] not in [item['to'] for item in early.values()], 'forks reused To tag'
                learned.update(rseq=rseq, rack=f'{rseq} 1 INVITE', branch=branch + '-prack-' + name,
                               prack_ok=False, provisional_status=status)
                early[name] = learned
                details_order.append(f'{status} reliable INVITE {name}')
                publish_details(early, order=details_order)
            else:
                item = early[name]
                assert all(learned[key] == item[key] for key in learned) and item['rseq'] == rseq, \
                    'reliable provisional dialog changed'
                # A duplicate 18x does not reset the PRACK client timer.
            if len(early) == 2 and not pracks_started:
                # Same caller CSeq, distinct transactions and early-dialog identities.
                packets = []
                for name in ('A', 'B'):
                    item = early[name]
                    packet = request('PRACK', call, item['branch'], 2, item['to'], item['uri'],
                                     item['routes'], extra=f'RAck: {item["rack"]}\r\n')
                    item['packet'] = packet
                    packets.append(packet)
                    pending[name] = dict(packet=packet, next_send=time.monotonic() + .5, interval=1)
                send_batch(sock, packets)
                pracks_started = True
                publish_details(early, overlapping_prack_cseq=2)
            continue
        assert status == 200, ('unexpected or leaked forked INVITE final', status, response)
        assert len(early) == 2 and all(item['prack_ok'] for item in early.values()), \
            'INVITE 200 preceded two independently correlated PRACK 200 responses'
        final = dialog(response)
        assert final['peer'] == winner, ('wrong winner', final, winner)
        assert all(final[key] == early[winner][key] for key in final), 'winning dialog identity changed'
        assert 'asterisk' in field(response, 'Server').lower(), 'winner is not real Asterisk'
        details_order.append(f'200 INVITE {winner}')
        publish_details(early, order=details_order, winner_to=final['to'], winner_uri=final['uri'])
        break
    assert final is not None, 'forked INVITE packet bound exceeded'
    ack = request('ACK', call, branch + '-ack', 1, final['to'], final['uri'], final['routes'])
    send_batch(sock, [ack])
    bye = request('BYE', call, branch + '-bye', 3, final['to'], final['uri'], final['routes'])
    details_order.append(f'ACK {winner}')

    def late_response(response):
        assert field(response, 'Call-ID') == call, response
        cseq = field(response, 'CSeq')
        if cseq == '1 INVITE':
            status = correlated(response, call, 'INVITE', 1, branch)
            if status in (180, 183):
                # A previously sent reliable provisional can arrive after final success.
                learned = dialog(response)
                item = early[learned['peer']]
                assert all(learned[key] == item[key] for key in learned), response
                assert field(response, 'RSeq') == item['rseq'], response
            else:
                assert status == 200 and field(response, 'To') == final['to'], \
                    ('leaked sibling final or unexpected INVITE response', response)
                send_batch(sock, [ack])
        elif cseq == '2 PRACK':
            matches = [item for item in early.values() if item['to'] == field(response, 'To')]
            assert len(matches) == 1, ('unknown late PRACK identity', response)
            item = matches[0]
            assert correlated(response, call, 'PRACK', 2, item['branch'], item['to']) == 200, response
        else:
            assert correlated(response, call, 'BYE', 3, branch + '-bye', final['to']) == 200, response
            return True
        return False

    deadline = time.monotonic() + 5
    next_send, interval = time.monotonic(), .5
    bye_ok = False
    for _ in range(64):
        now = time.monotonic()
        assert now < deadline, 'winner BYE 200 deadline expired'
        if now >= next_send:
            send_batch(sock, [bye])
            next_send = time.monotonic() + interval
            interval = min(interval * 2, 2)
        response = receive(sock, min(deadline, next_send))
        if response is not None and late_response(response):
            bye_ok = True
            details_order.append(f'200 BYE {winner}')
            break
    assert bye_ok, 'winner BYE packet bound exceeded'
    quiet_started = time.monotonic()
    deadline = quiet_started + 2
    for _ in range(64):
        response = receive(sock, deadline)
        if response is None:
            break
        late_response(response)
    else:
        raise AssertionError('post-BYE late response packet bound exceeded')
    publish_details(early, order=details_order, no_leaked_487=True,
                    post_bye_watch_seconds=round(time.monotonic() - quiet_started, 6))


def case(name, operation):
    started = time.monotonic()
    error = None
    try:
        operation()
    except Exception:
        error = traceback.format_exc()
        print(f'FAIL {name}: {error}', flush=True)
    else:
        print(f'PASS {name}', flush=True)
    RESULTS.append(dict(name=name, seconds=round(time.monotonic() - started, 6), error=error))
    return error is None


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'both-pracked.json').unlink(missing_ok=True)
    winner = os.environ.get('WINNER', '')
    if case('winner-selection', lambda: require_winner(winner)):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(SOURCE)
            if case('ksip-and-two-captures-ready', lambda: ready(sock)):
                case(f'real-fork-same-cseq-pracks-winner-{winner}', lambda: fork_call(sock, winner))
    failures = sum(result['error'] is not None for result in RESULTS)
    suite = ET.Element('testsuite', name='ksip-real-prack-fork', tests=str(len(RESULTS)), failures=str(failures))
    for result in RESULTS:
        test = ET.SubElement(suite, 'testcase', name=result['name'], time=str(result['seconds']))
        if result['error']:
            ET.SubElement(test, 'failure', message='assertion failed').text = result['error']
    ET.ElementTree(suite).write(OUT / 'junit.xml', encoding='utf-8', xml_declaration=True)
    (OUT / 'results.json').write_text(json.dumps(dict(results=RESULTS, details=DETAILS), indent=2) + '\n', encoding='utf-8')
    print(f'RESULT tests={len(RESULTS)} failures={failures}', json.dumps(DETAILS, sort_keys=True), flush=True)
    return bool(failures)


def require_winner(winner):
    assert winner in PEERS, 'WINNER must explicitly select A or B'


if __name__ == '__main__':
    raise SystemExit(main())
