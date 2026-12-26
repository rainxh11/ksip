"""Real UDP RFC3262 gate for the plain single-peer non-media proxy.

Run only in Linux Docker --network none, with the stock proxy component:
  python3 -Bu scripts/prack_wire.py [--configured-alternate] KSIP_BINARY artifacts/proxy.wasm [EVIDENCE_DIR]
"""
import argparse
import json
import os
import re
import secrets
import select
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from fork_challenge_wire import headers, one

PROXY = ('127.0.0.1', 15060)
CALLER = ('127.0.0.2', 15061)
PEER = ('127.0.0.3', 15070)
ROGUE = ('127.0.0.4', 15071)
TARGET = b'sip:100@127.0.0.3:15070'
CONFIG = '''[server]
listen = "127.0.0.1:15060"
workers = 2
queue_capacity = 32
[routing]
component = "router.wasm"
allow_edits = false
[application]
domain = "sip.lab.invalid"
[proxy]
advertised = "127.0.0.1:15060"
trusted_ingress = "127.0.0.2:15061"
upstream = "127.0.0.3:15070"
target_domain = "asterisk-a.invalid"
'''


def branch(packet):
    values = headers(packet, 'via')
    assert values, 'missing Via'
    match = re.search(rb'(?:^|;)\s*branch=([^;\s,]+)', values[0], re.I)
    assert match, 'missing transaction branch'
    return match.group(1)


def response(request, status, remote_tag, extra=(), body=b''):
    lines = [f'SIP/2.0 {status}'.encode()]
    for name in ('via', 'from', 'to', 'call-id', 'cseq'):
        found = headers(request, name)
        assert found, f'missing {name}'
        for value in found:
            if name == 'to' and b';tag=' not in value:
                value += b';tag=' + remote_tag
            lines.append(name.encode() + b': ' + value)
    lines.extend(extra)
    return b'\r\n'.join(lines + [b'Content-Length: ' + str(len(body)).encode(), b'', b'']) + body


class Wire:
    def __init__(self, client, upstream, rogue):
        self.client, self.upstream, self.rogue = client, upstream, rogue
        self.sockets = (client, upstream, rogue)
        self.trace = []
        self.checks = []
        self.flows = []

    def record(self, direction, sock, packet):
        assert len(packet) <= 16384 and len(self.trace) < 2048, 'wire evidence bound exceeded'
        self.trace.append({'direction': direction, 'endpoint': list(sock.getsockname()),
                           'time': time.time(), 'packet': packet.decode('ascii')})

    def send(self, sock, packet):
        self.record('to-ksip', sock, packet)
        sock.sendto(packet, PROXY)

    def recv(self, sock, call_id, method, cseq, prefix, timeout=3, repeats=()):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not select.select([sock], [], [], min(.1, max(0, deadline - time.monotonic())))[0]:
                continue
            packet, source = sock.recvfrom(16385)
            assert source == PROXY, f'unexpected sender {source}'
            self.record('from-ksip', sock, packet)
            if packet in repeats:
                continue
            assert packet.startswith(prefix), (prefix, packet[:300])
            assert one(packet, 'call-id') == call_id, packet[:300]
            assert one(packet, 'cseq') == f'{cseq} {method}'.encode(), packet[:300]
            assert int(one(packet, 'content-length')) == len(packet.partition(b'\r\n\r\n')[2]), 'body length changed'
            return packet
        raise AssertionError(f'bounded wire deadline: {prefix!r} {cseq} {method}')

    def quiet(self, duration=.08):
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            ready = select.select(self.sockets, [], [], max(0, deadline - time.monotonic()))[0]
            if ready:
                packet, source = ready[0].recvfrom(16385)
                self.record('from-ksip', ready[0], packet)
                raise AssertionError(f'unexpected forwarding/reply from {source}: {packet[:300]!r}')

    def passed(self, name):
        self.checks.append(name)
        print(f'PASS {name}', flush=True)

    def silent(self, name, packet, sock=None):
        self.send(sock or self.client, packet)
        self.quiet()
        self.passed(name)


class Flow:
    def __init__(self, wire, name, negotiation=b'Supported: 100rel', rseq=17):
        self.wire, self.name = wire, name
        token = secrets.token_hex(8).encode()
        self.call_id = b'prack-' + name.encode() + b'-' + token + b'@lab.invalid'
        self.from_value = b'<sip:caller@sip.lab.invalid>;tag=caller-' + token
        self.to_value = b'<sip:100@sip.lab.invalid>;tag=peer-' + token
        self.remote_tag = b'peer-' + token
        self.invite_branch = b'z9hG4bK-invite-' + token
        self.rseq = rseq
        self.route = None
        extra = [negotiation] if negotiation else []
        self.invite = self.request('INVITE', 1, self.invite_branch, to=b'<sip:100@sip.lab.invalid>',
                                   uri=b'sip:100@sip.lab.invalid', route=False, extra=extra)
        self.pracks = []
        wire.flows.append(self)

    def request(self, method, cseq, via_branch=None, to=None, uri=TARGET, route=True, extra=(), call_id=None, from_value=None):
        via_branch = via_branch or b'z9hG4bK-' + secrets.token_hex(12).encode()
        lines = [method.encode() + b' ' + uri + b' SIP/2.0',
                 b'Via: SIP/2.0/UDP 127.0.0.2:15061;branch=' + via_branch,
                 b'From: ' + (from_value or self.from_value), b'To: ' + (to or self.to_value),
                 b'Call-ID: ' + (call_id or self.call_id), f'CSeq: {cseq} {method}'.encode(),
                 b'Contact: <sip:caller@127.0.0.2:15061>', b'Max-Forwards: 70']
        if route:
            assert self.route, 'early route not learned by fixture'
            lines.extend(b'Route: ' + value for value in self.route)
        lines.extend(extra)
        return b'\r\n'.join(lines + [b'Content-Length: 0', b'', b''])

    def start(self):
        w = self.wire
        w.send(w.client, self.invite)
        self.forwarded = w.recv(w.upstream, self.call_id, 'INVITE', 1, b'INVITE ')
        assert one(self.forwarded, 'from') == self.from_value
        assert headers(self.forwarded, 'via')[1:] == headers(self.invite, 'via')
        assert branch(self.forwarded) != self.invite_branch
        assert one(self.forwarded, 'max-forwards') == b'69'
        assert headers(self.forwarded, 'supported') == headers(self.invite, 'supported')
        assert headers(self.forwarded, 'require') == headers(self.invite, 'require')
        w.recv(w.client, self.call_id, 'INVITE', 1, b'SIP/2.0 100 ')

    def provisional(self, rseq=None, require=True, contact=TARGET, remote_tag=None, rseq_headers=None, body=b''):
        rseq = self.rseq if rseq is None else rseq
        extra = [b'Record-Route: ' + value for value in headers(self.forwarded, 'record-route')]
        assert extra, 'plain proxy omitted Record-Route'
        if contact is not None:
            extra.append(b'Contact: <' + contact + b'>')
        if require:
            extra.append(b'Require: 100rel')
        extra.extend(rseq_headers if rseq_headers is not None else [f'RSeq: {rseq}'.encode()])
        packet = response(self.forwarded, '183 Session Progress', remote_tag or self.remote_tag, extra, body)
        self.wire.send(self.wire.upstream, packet)
        received = self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 183 ')
        assert one(received, 'from') == self.from_value
        if self.route is None:
            self.route = list(reversed(headers(received, 'record-route')))
            assert self.route, 'caller did not receive early route set'
        return packet, received

    def prack(self, cseq=2, rack=None, **changes):
        rack = f'{self.rseq} 1 INVITE'.encode() if rack is None else rack
        return self.request('PRACK', cseq, extra=[b'RAck: ' + rack], **changes)

    def forwarded_prack(self, packet, cseq=2, rack=None, repeats=()):
        self.wire.send(self.wire.client, packet)
        forwarded = self.wire.recv(self.wire.upstream, self.call_id, 'PRACK', cseq, b'PRACK ', repeats=repeats)
        assert forwarded.split(b'\r\n', 1)[0] == b'PRACK ' + TARGET + b' SIP/2.0'
        for name in ('from', 'to', 'call-id', 'cseq', 'rack', 'contact'):
            assert headers(forwarded, name) == headers(packet, name), f'PRACK changed {name}'
        assert one(forwarded, 'rack') == (rack or f'{self.rseq} 1 INVITE'.encode())
        assert headers(forwarded, 'via')[1:] == headers(packet, 'via')
        assert branch(forwarded) not in {branch(packet), branch(self.forwarded)}, 'PRACK reused the INVITE or caller branch'
        assert one(forwarded, 'max-forwards') == b'69'
        self.pracks.append((packet, forwarded, cseq))
        return forwarded

    def prack_ok(self, forwarded, cseq=2):
        self.wire.send(self.wire.upstream, response(forwarded, '200 OK', self.remote_tag))
        final = self.wire.recv(self.wire.client, self.call_id, 'PRACK', cseq, b'SIP/2.0 200 ')
        assert one(final, 'from') == self.from_value and one(final, 'to') == self.to_value
        return final

    def final_ok(self, bye_cseq=4):
        extra = [b'Record-Route: ' + value for value in headers(self.forwarded, 'record-route')]
        extra.append(b'Contact: <' + TARGET + b'>')
        self.wire.send(self.wire.upstream, response(self.forwarded, '200 OK', self.remote_tag, extra))
        final = self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 200 ')
        assert one(final, 'from') == self.from_value and one(final, 'to') == self.to_value
        assert one(final, 'contact') == b'<' + TARGET + b'>'
        self.wire.send(self.wire.client, self.request('ACK', 1))
        ack = self.wire.recv(self.wire.upstream, self.call_id, 'ACK', 1, b'ACK ')
        assert one(ack, 'from') == self.from_value and one(ack, 'to') == self.to_value
        self.wire.send(self.wire.client, self.request('BYE', bye_cseq))
        bye = self.wire.recv(self.wire.upstream, self.call_id, 'BYE', bye_cseq, b'BYE ')
        assert one(bye, 'from') == self.from_value and one(bye, 'to') == self.to_value
        self.wire.send(self.wire.upstream, response(bye, '200 OK', self.remote_tag))
        self.wire.recv(self.wire.client, self.call_id, 'BYE', bye_cseq, b'SIP/2.0 200 ')
        self.wire.quiet()

    def negative_final(self, status='487 Request Terminated'):
        self.wire.send(self.wire.upstream, response(self.forwarded, status, self.remote_tag))
        ack = self.wire.recv(self.wire.upstream, self.call_id, 'ACK', 1, b'ACK ')
        assert headers(ack, 'via') == headers(self.forwarded, 'via')[:1], 'non-2xx branch ACK identity changed'
        final = self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 ' + status.split(' ', 1)[0].encode() + b' ')
        self.wire.send(self.wire.client, self.request('ACK', 1, self.invite_branch, to=one(final, 'to'),
                                                    uri=b'sip:100@sip.lab.invalid', route=False))
        return final


def negative_pracks(flow):
    w = flow.wire
    valid = flow.prack()
    rack_line = b'RAck: 17 1 INVITE\r\n'
    variants = [
        ('missing-rack', valid.replace(rack_line, b'')),
        ('duplicate-rack', valid.replace(rack_line, rack_line + rack_line)),
        ('rack-extra-token', valid.replace(rack_line, b'RAck: 17 1 INVITE extra\r\n')),
        ('rack-negative', valid.replace(rack_line, b'RAck: -1 1 INVITE\r\n')),
        ('rack-zero', valid.replace(rack_line, b'RAck: 0 1 INVITE\r\n')),
        ('rack-overflow', valid.replace(rack_line, b'RAck: 4294967296 1 INVITE\r\n')),
        ('wrong-rseq', valid.replace(rack_line, b'RAck: 18 1 INVITE\r\n')),
        ('wrong-invite-cseq', valid.replace(rack_line, b'RAck: 17 2 INVITE\r\n')),
        ('wrong-rack-method', valid.replace(rack_line, b'RAck: 17 1 OPTIONS\r\n')),
        ('nonadvancing-prack-cseq', valid.replace(b'CSeq: 2 PRACK', b'CSeq: 1 PRACK')),
        ('wrong-from-tag', valid.replace(flow.from_value, flow.from_value + b'-other')),
        ('wrong-to-tag', valid.replace(flow.to_value, flow.to_value + b'-other')),
        ('wrong-call-id', valid.replace(flow.call_id, b'not-the-early-dialog@lab.invalid')),
        ('wrong-remote-target', valid.replace(b'PRACK ' + TARGET, b'PRACK sip:other@127.0.0.3:15070', 1)),
        ('missing-local-route', valid.replace(b'Route: ' + flow.route[0] + b'\r\n', b'')),
        ('wrong-local-route', valid.replace(b'Route: ' + flow.route[0], b'Route: <sip:127.0.0.9:15060;lr>')),
    ]
    for name, packet in variants:
        assert packet != valid, f'negative fixture did not change {name}'
        w.silent(name, packet)
    w.silent('wrong-source-endpoint', valid, w.rogue)
    return valid


def successful_and_negative(w):
    flow = Flow(w, 'supported')
    flow.start()
    forged = response(flow.forwarded, '183 Session Progress', flow.remote_tag,
                      [b'Require: 100rel', b'RSeq: 17', b'Contact: <' + TARGET + b'>']
                      + [b'Record-Route: ' + value for value in headers(flow.forwarded, 'record-route')])
    w.silent('wrong-source-reliable183-not-learned-or-forwarded', forged, w.rogue)
    original_183, received_183 = flow.provisional()
    assert one(received_183, 'rseq') == b'17' and headers(received_183, 'require') == [b'100rel']
    valid = negative_pracks(flow)
    first = flow.forwarded_prack(valid)
    # A caller retransmission does not resend pending PRACK; its native timer does.
    w.send(w.client, valid)
    w.quiet(.08)
    retransmit = w.recv(w.upstream, flow.call_id, 'PRACK', 2, b'PRACK ', timeout=1.2)
    assert retransmit == first, 'native timer changed PRACK bytes/branch/RAck'
    first_ok = flow.prack_ok(first)
    w.send(w.client, valid)
    assert w.recv(w.client, flow.call_id, 'PRACK', 2, b'SIP/2.0 200 ') == first_ok, 'PRACK final retransmission was not cached exactly'
    w.quiet()
    w.passed('valid-prack-native-timer-and-cached-final')
    w.send(w.upstream, original_183)
    assert w.recv(w.client, flow.call_id, 'INVITE', 1, b'SIP/2.0 183 ') == received_183, 'reliable183 retransmission changed identity'
    w.silent('consumed-rack-not-reusable-with-fresh-transaction', flow.prack(3))
    flow.provisional(18)
    second_request = flow.prack(3, b'18 1 INVITE')
    second = flow.forwarded_prack(second_request, 3, b'18 1 INVITE')
    assert branch(first) != branch(second), 'different PRACK transactions shared a branch'
    flow.prack_ok(second, 3)
    flow.final_ok()
    w.silent('closed-dialog-rejects-fresh-prack', flow.prack(5, b'18 1 INVITE'))
    # Completed transaction replay remains native even after dialog teardown.
    w.send(w.client, valid)
    assert w.recv(w.client, flow.call_id, 'PRACK', 2, b'SIP/2.0 200 ') == first_ok
    w.quiet()
    w.passed('reliable183-replay-two-pracks-confirmed-ack-bye-and-no-stray-relay')


def pipelined(w, name='required-pipeline', initial=41):
    flow = Flow(w, name, b'Require: 100rel', initial)
    flow.start()
    flow.provisional()
    first_request = flow.prack()
    first = flow.forwarded_prack(first_request)
    # RFC3262 permits the next reliable provisional after PRACK was sent,
    # independently of the completion of that PRACK transaction.
    flow.provisional(initial + 1)
    second_request = flow.prack(3, f'{initial + 1} 1 INVITE'.encode())
    second = flow.forwarded_prack(second_request, 3, f'{initial + 1} 1 INVITE'.encode(), repeats=(first,))
    assert branch(first) != branch(second)
    second_ok = flow.prack_ok(second, 3)
    first_ok = flow.prack_ok(first, 2)
    for request_packet, cseq, cached in ((first_request, 2, first_ok), (second_request, 3, second_ok)):
        w.send(w.client, request_packet)
        assert w.recv(w.client, flow.call_id, 'PRACK', cseq, b'SIP/2.0 200 ') == cached
    w.quiet()
    flow.final_ok()
    w.silent(name + '-closed-state-not-reused', flow.prack(5, f'{initial + 1} 1 INVITE'.encode()))
    w.passed(name + '-next-rseq-before-prack200-and-out-of-order-completion')


def unsupported_learning(w):
    for name, negotiation, require, contact, rseq_headers in (
        ('unnegotiated', None, True, TARGET, None),
        ('unreliable183', b'Supported: 100rel', False, TARGET, None),
        ('missing-contact', b'Supported: 100rel', True, None, None),
        ('missing-rseq', b'Supported: 100rel', True, TARGET, []),
        ('duplicate-rseq', b'Supported: 100rel', True, TARGET, [b'RSeq: 17', b'RSeq: 17']),
        ('zero-initial-rseq', b'Supported: 100rel', True, TARGET, [b'RSeq: 0']),
        ('large-initial-rseq', b'Supported: 100rel', True, TARGET, [b'RSeq: 2147483648']),
    ):
        flow = Flow(w, name, negotiation)
        flow.start()
        flow.provisional(require=require, contact=contact, rseq_headers=rseq_headers)
        w.silent(name + '-cannot-admit-prack', flow.prack())
        flow.negative_final()
        w.quiet()
    w.passed('unsupported-reliable-learning-cases-finalize-without-orphan-traffic')


def ambiguous_learning(w):
    for name, changes in (
        ('ambiguous-contact', {'contact': b'sip:other@127.0.0.3:15070'}),
        ('ambiguous-tag', {'remote_tag': b'different-early-tag'}),
        ('changed-same-rseq', {'body': b'changed reliable response'}),
    ):
        flow = Flow(w, name)
        flow.start()
        flow.provisional()
        flow.provisional(**changes)
        w.silent(name + '-seals-original-early-admission', flow.prack())
        flow.negative_final()
        w.quiet()
    w.passed('ambiguous-early-state-fails-closed')


def unacknowledged_sequence(w):
    flow = Flow(w, 'unacknowledged-sequence', rseq=61)
    flow.start()
    flow.provisional()
    flow.provisional(62)
    w.silent('next-rseq-before-prack-sent-seals-admission', flow.prack())
    flow.negative_final()
    w.quiet()


def cancel_race(w, cancel_first):
    name = 'cancel-before-prack' if cancel_first else 'prack-before-cancel'
    flow = Flow(w, name, rseq=71)
    flow.start()
    flow.provisional()
    prack_request = flow.prack()
    forwarded = None if cancel_first else flow.forwarded_prack(prack_request)
    cancel = flow.request('CANCEL', 1, flow.invite_branch, to=b'<sip:100@sip.lab.invalid>',
                          uri=b'sip:100@sip.lab.invalid', route=False)
    w.send(w.client, cancel)
    cancel_ok = w.recv(w.client, flow.call_id, 'CANCEL', 1, b'SIP/2.0 200 ')
    assert one(cancel_ok, 'from') == flow.from_value
    downstream_cancel = w.recv(w.upstream, flow.call_id, 'CANCEL', 1, b'CANCEL ', repeats=(() if forwarded is None else (forwarded,)))
    assert branch(downstream_cancel) == branch(flow.forwarded), 'CANCEL left the INVITE transaction branch'
    w.send(w.upstream, response(downstream_cancel, '200 OK', flow.remote_tag))
    final = flow.negative_final()
    # Already learned reliable responses remain PRACK-able during retained
    # INVITE lifetime, including after cancellation/final completion.
    if cancel_first:
        forwarded = flow.forwarded_prack(prack_request)
    cached = flow.prack_ok(forwarded)
    w.send(w.client, prack_request)
    assert w.recv(w.client, flow.call_id, 'PRACK', 2, b'SIP/2.0 200 ') == cached
    w.quiet()
    # A post-cancellation reliable response cannot teach a new RAck.
    late = response(flow.forwarded, '183 Session Progress', flow.remote_tag,
                    [b'Require: 100rel', b'RSeq: 72', b'Contact: <' + TARGET + b'>']
                    + [b'Record-Route: ' + value for value in headers(flow.forwarded, 'record-route')])
    w.send(w.upstream, late)
    w.quiet()
    w.silent(name + '-no-new-learning-after-cancel', flow.prack(3, b'72 1 INVITE'))
    w.send(w.client, flow.invite)
    assert w.recv(w.client, flow.call_id, 'INVITE', 1, b'SIP/2.0 487 ') == final, 'late PRACK changed cancelled INVITE final'
    w.send(w.client, flow.request('ACK', 1, flow.invite_branch, to=one(final, 'to'),
                                  uri=b'sip:100@sip.lab.invalid', route=False))
    w.quiet(.12)
    w.passed(name + '-learned-prack-completes-without-branch-revival')


def wire_summary(w):
    summary = []
    for flow in w.flows:
        received = [item['packet'].encode() for item in w.trace if item['direction'] == 'from-ksip'
                    and tuple(item['endpoint']) == PEER and headers(item['packet'].encode(), 'call-id') == [flow.call_id]]
        invites = [packet for packet in received if packet.startswith(b'INVITE ')]
        assert invites and {branch(packet) for packet in invites} == {branch(flow.forwarded)}, 'duplicate logical INVITE branch in actual wire evidence'
        pracks = [packet for packet in received if packet.startswith(b'PRACK ')]
        expected = {branch(packet) for _, packet, _ in flow.pracks}
        assert {branch(packet) for packet in pracks} == expected, 'unmatched or duplicate logical PRACK branch escaped'
        for original, forwarded, cseq in flow.pracks:
            actual = [packet for packet in pracks if branch(packet) == branch(forwarded)]
            assert actual and all(packet == forwarded for packet in actual), 'native PRACK retransmission changed bytes'
            assert one(forwarded, 'cseq') == f'{cseq} PRACK'.encode() and one(forwarded, 'rack') == one(original, 'rack')
        summary.append({'call_id': flow.call_id.decode(), 'invite_branch': branch(flow.forwarded).decode(),
                        'invite_packets': len(invites), 'prack_packets': len(pracks),
                        'prack_branches': sorted(value.decode() for value in expected)})
    w.quiet(.3)
    w.passed('wire-identities-logical-branches-and-no-stray-traffic')
    return summary


def ready(w, server):
    health = (b'OPTIONS sip:health@localhost SIP/2.0\r\n'
              b'Via: SIP/2.0/UDP 127.0.0.2:15061;branch=z9hG4bK-prack-health\r\n'
              b'From: <sip:health@localhost>;tag=health\r\nTo: <sip:health@localhost>\r\n'
              b'Call-ID: prack-health@lab.invalid\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n')
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        assert server.poll() is None, 'KSIP exited during readiness'
        w.send(w.client, health)
        try:
            w.recv(w.client, b'prack-health@lab.invalid', 'OPTIONS', 1, b'SIP/2.0 200 ', timeout=.4)
            return
        except AssertionError as exc:
            if not str(exc).startswith('bounded wire deadline:'):
                raise
    raise AssertionError('native UDP readiness deadline')


def main():
    if not Path('/.dockerenv').is_file() or {item.name for item in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('run inside Linux Docker --network none')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configured-alternate', action='store_true',
                        help='Configure a second backend but keep all calls on the primary')
    parser.add_argument('binary', type=Path)
    parser.add_argument('component', type=Path)
    parser.add_argument('evidence', nargs='?', type=Path)
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    component = args.component.resolve()
    evidence = args.evidence.resolve() if args.evidence else None
    if evidence:
        evidence.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ksip-prack-') as temporary, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rogue:
        for sock, address in ((client, CALLER), (upstream, PEER), (rogue, ROGUE)):
            sock.bind(address)
        w = Wire(client, upstream, rogue)
        config = Path(temporary) / 'server.toml'
        # The unused backend is also our adversarial socket. Its configured
        # address alone must not authorize provisional responses or PRACKs.
        group = f'''[proxy.group]
alternate = "{ROGUE[0]}:{ROGUE[1]}"
serial_domain = "serial.invalid"
parallel_domain = "parallel.invalid"
redirect_domain = "redirect.invalid"
''' if args.configured_alternate else ''
        config.write_text(CONFIG + group, encoding='utf-8')
        shutil.copyfile(component, config.with_name('router.wasm'))
        log_path = evidence / 'server.log' if evidence else Path(temporary) / 'server.log'
        summary = None
        failure = None
        with log_path.open('wb') as log, subprocess.Popen([binary, '--config', str(config)], stdout=log,
                                                       stderr=subprocess.STDOUT, env={**os.environ, 'NO_COLOR': '1'}) as server:
            try:
                ready(w, server)
                successful_and_negative(w)
                pipelined(w)
                pipelined(w, 'rseq-signed-boundary', 2147483647)
                unsupported_learning(w)
                ambiguous_learning(w)
                unacknowledged_sequence(w)
                cancel_race(w, True)
                cancel_race(w, False)
                # The same running listener must still establish a fresh call
                # after all negative and cancellation state has settled.
                pipelined(w, 'fresh-after-negative-and-cancel', 91)
                summary = wire_summary(w)
                if args.configured_alternate:
                    w.quiet()
                    w.passed('configured-alternate-received-no-traffic')
            except Exception as exc:
                failure = f'{type(exc).__name__}: {exc}'
                raise
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=3)
                    raise AssertionError('KSIP did not stop within bounded shutdown deadline')
                if evidence:
                    (evidence / 'wire.json').write_text(json.dumps(w.trace, indent=2) + '\n', encoding='utf-8')
                    (evidence / 'results.json').write_text(json.dumps({'checks': w.checks, 'flows': summary,
                                                                      'configured_alternate': args.configured_alternate,
                                                                      'failure': failure,
                                                                      'failures': int(failure is not None or server.returncode != 0),
                                                                      'server_exit_code': server.returncode}, indent=2) + '\n', encoding='utf-8')
            assert server.returncode == 0, f'KSIP shutdown exit {server.returncode}; see {log_path}'
        print(f'RESULT checks={len(w.checks)} flows={len(w.flows)} failures=0', flush=True)


if __name__ == '__main__':
    main()
