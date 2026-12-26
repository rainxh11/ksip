"""Forward each native NG datagram once; inject per-call loss without retry."""
import json
import secrets
import select
import socket
import time
from pathlib import Path

IP = '172.29.105.12'
KSIP = '172.29.105.10'
SOURCE = '172.29.105.20'
RELAY = ('172.29.105.13', 2223)
MAX_PACKET = 16384
modes = {}
events = []


def exchange(packet, target):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.settimeout(.6)
        upstream.connect(target)
        upstream.sendall(packet)
        return upstream.recv(MAX_PACKET + 1)


def query(callid):
    cookie = ('fault-witness-' + secrets.token_hex(8)).encode()
    data = exchange(cookie + b' ' + json.dumps({'command': 'query', 'call-id': callid}).encode(), RELAY)
    prefix, body = data.split(b' ', 1)
    assert prefix == cookie and len(data) <= MAX_PACKET, 'allocation witness reply invalid'
    result = json.loads(body)
    return result.get('result') == 'ok' and bool(result.get('tags'))


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ng, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        ng.bind((IP, 2223))
        control.bind((IP, 9000))
        deadline = time.monotonic() + 180
        with (Path('/artifacts') / 'forwarder-events.jsonl').open('w', encoding='utf-8') as log:
            while time.monotonic() < deadline:
                for current in select.select([ng, control], [], [], .1)[0]:
                    packet, sender = current.recvfrom(MAX_PACKET + 1)
                    if len(packet) > MAX_PACKET:
                        raise RuntimeError('forwarder input bound exceeded')
                    if current is control:
                        if sender[0] != SOURCE:
                            continue
                        request = json.loads(packet)
                        if request.get('action') == 'configure':
                            callid, mode = request.get('call_id'), request.get('mode')
                            assert isinstance(callid, str) and callid.startswith('fault-') and len(callid) <= 128
                            assert mode in ('lost-offer-reply', 'lost-delete-reply', 'unavailable', 'pass')
                            assert callid not in modes and len(modes) < 8, 'bounded immutable call modes'
                            modes[callid] = mode
                        elif request.get('action') != 'status':
                            raise ValueError('unknown control action')
                        current.sendto(json.dumps({'ok': True, 'events': events}).encode(), sender)
                        continue
                    if sender[0] != KSIP:
                        continue
                    cookie, body = packet.split(b' ', 1)
                    request = json.loads(body)
                    command, callid = request.get('command'), request.get('call-id')
                    assert command in ('offer', 'answer', 'delete', 'query') and callid in modes
                    if command == 'query':
                        assert request == {'command': 'query', 'call-id': callid}, 'native query must be read-only and call-scoped'
                    assert len(cookie) <= 128 and len(events) < 32, 'forwarder event bound exceeded'
                    mode = modes[callid]
                    target = (RELAY[0], 2224) if mode == 'unavailable' else RELAY
                    event = {'call_id': callid, 'command': command, 'cookie': cookie.decode('ascii'),
                             'mode': mode, 'destination_port': target[1], 'time': time.time(),
                             'result': None, 'reply_forwarded': False, 'allocation_confirmed': False}
                    try:
                        reply = exchange(packet, target)
                        prefix, value = reply.split(b' ', 1)
                        assert prefix == cookie and len(reply) <= MAX_PACKET, 'upstream reply invalid'
                        result = json.loads(value)
                        event['result'] = result.get('result')
                        event['error_reason'] = result.get('error-reason')
                        if mode == 'lost-offer-reply' and command == 'offer':
                            assert result.get('result') == 'ok' and result.get('sdp'), 'offer did not allocate'
                            event['allocation_confirmed'] = query(callid)
                            assert event['allocation_confirmed'], 'real relay query did not witness allocation'
                            # The real successful reply is intentionally never sent to KSIP.
                        elif mode == 'lost-delete-reply' and command == 'delete':
                            assert result.get('result') == 'ok' and not result.get('sdp'), 'delete did not succeed at real relay'
                            # Suppress only the real successful deletion reply. A native
                            # read-only reconciliation query must pass without help.
                        else:
                            ng.sendto(reply, sender)
                            event['reply_forwarded'] = True
                    except OSError as exc:
                        event['network_error'] = type(exc).__name__
                    events.append(event)
                    log.write(json.dumps(event) + '\n')
                    log.flush()
        raise RuntimeError('forwarder lifetime bound exceeded')


if __name__ == '__main__':
    main()
