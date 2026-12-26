"""Require the added 180-before-CANCEL case on both independent capture legs."""
import json
import sys
from pathlib import Path

from cancel_gate import PEER, PROXY, branch, event, field, validate as transaction_gate
from provisional_gate import CALLER, MAX_FORWARD_DELAY, capture

EXPECTED = [('INVITE', 180), ('CANCEL', 200), ('INVITE', 487)]


def semantics(messages):
    result = []
    for message in messages:
        item = event(message)
        if item[1] is None:
            raise ValueError('request in client response log')
        if item[1] != 100 and item not in result:
            result.append(item)
    return result


def caller_inputs(packets, callid):
    result = []
    for _, src, dst, message in packets:
        if (src, dst) == (CALLER, PROXY) and field(message, 'Call-ID') == callid \
                and event(message) in {('INVITE', None), ('CANCEL', None)}:
            result.append(message.replace(callid, '<call-id>').replace(branch(message), '<branch>'))
    return result


def validate(clients, upstream, responses):
    clients, upstream = list(clients), list(upstream)
    if semantics(responses) != EXPECTED:
        raise ValueError('observed CANCEL response semantics differ from required sequence')
    callid = field(responses[0], 'Call-ID')
    clients = [p for p in clients if p[1:3] in {(CALLER, PROXY), (PROXY, CALLER)}
               and field(p[3], 'Call-ID') == callid]
    upstream = [p for p in upstream if p[1:3] in {(PROXY, PEER), (PEER, PROXY)}
                and field(p[3], 'Call-ID') == callid]
    transaction_gate(responses, [(src, dst, msg) for _, src, dst, msg in upstream])

    def one(packets, source, key):
        found = [p for p in packets if p[1] == source and event(p[3]) == key]
        if len(found) != 1:
            raise ValueError(f'expected one {source} {key}, found {len(found)}')
        return found[0]

    invite = one(clients, CALLER, ('INVITE', None))
    incoming = one(upstream, PEER, ('INVITE', 180))
    ring = one(clients, PROXY, ('INVITE', 180))
    cancel = one(clients, CALLER, ('CANCEL', None))
    outgoing = one(upstream, PROXY, ('CANCEL', None))
    ok = one(clients, PROXY, ('CANCEL', 200))
    final = one(clients, PROXY, ('INVITE', 487))
    peer_final = one(upstream, PEER, ('INVITE', 487))
    ack = one(clients, CALLER, ('ACK', None))
    number = field(invite[3], 'CSeq').split()[0]
    caller_branch = branch(invite[3])
    allowed = {(CALLER, ('INVITE', None)), (CALLER, ('CANCEL', None)),
               (CALLER, ('ACK', None)), (PROXY, ('INVITE', 100)),
               (PROXY, ('INVITE', 180)), (PROXY, ('CANCEL', 200)), (PROXY, ('INVITE', 487))}
    for _, src, _, message in clients:
        if (src, event(message)) not in allowed or branch(message) != caller_branch \
                or field(message, 'CSeq').split()[0] != number:
            raise ValueError('unexpected caller event or transaction identity')
    if not (invite[0] < incoming[0] <= ring[0] < cancel[0] <= outgoing[0]
            and cancel[0] < ok[0] and outgoing[0] < peer_final[0] <= final[0] < ack[0]):
        raise ValueError('180 must cross both legs before caller CANCEL and INVITE final')
    delay = ring[0] - incoming[0]
    if delay > MAX_FORWARD_DELAY:
        raise ValueError('180 forwarding exceeded local lab bound')
    for name in ('From', 'To', 'Contact'):
        if field(incoming[3], name) != field(ring[3], name):
            raise ValueError(f'180 changed {name} across proxy')
    if incoming[3].split('\r\n\r\n', 1)[-1] != ring[3].split('\r\n\r\n', 1)[-1]:
        raise ValueError('180 changed body across proxy')
    for name in ('From', 'To', 'Call-ID'):
        if field(invite[3], name) != field(cancel[3], name):
            raise ValueError(f'CANCEL changed original INVITE {name}')
    if invite[3].splitlines()[0].split()[1] != cancel[3].splitlines()[0].split()[1]:
        raise ValueError('CANCEL changed original request URI')
    wire_responses = [msg for _, src, _, msg in clients if src == PROXY]
    if semantics(wire_responses) != semantics(responses):
        raise ValueError('client log and caller capture disagree')
    return delay


def main(root):
    traces = []
    inputs = []
    for side in ('kamailio', 'ksip'):
        directory = root / side
        result = json.loads((directory / 'cancel-observed-result.json').read_text())
        if result.get('name') != 'cancel-observed' or result.get('error') is not None:
            raise ValueError(f'{side} observed CANCEL probe failed')
        with (directory / 'cancel-observed-client.log').open(newline='') as stream:
            responses = stream.read().split('\n---\n')
        clients = list(capture(directory / 'client.pcap'))
        delay = validate(clients, capture(directory / 'upstream.pcap'), responses)
        inputs.append(caller_inputs(clients, field(responses[0], 'Call-ID')))
        traces.append(semantics(responses))
        print(f'PASS {side} observed CANCEL cross-leg ordering; 180 delay={delay * 1000:.3f} ms')
    if traces[0] != traces[1]:
        raise ValueError('observed CANCEL strict response comparison failed')
    if inputs[0] != inputs[1]:
        raise ValueError('reference and candidate caller INVITE/CANCEL inputs differ')
    print(f'PASS observed CANCEL strict comparison: reference={traces[0]} candidate={traces[1]}')


if __name__ == '__main__':
    try:
        main(Path(sys.argv[1] if len(sys.argv) > 1 else '/artifacts'))
    except (ValueError, OSError, UnicodeError) as exc:
        print(f'FAIL observed CANCEL: {exc}', file=sys.stderr)
        sys.exit(1)
