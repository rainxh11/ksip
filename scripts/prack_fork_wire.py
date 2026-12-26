"""Real UDP PRACK branch gate: configured single, parallel, serial and redirect.

Linux Docker --network none only, using the stock routing component:
  python3 -Bu scripts/prack_fork_wire.py KSIP_BINARY artifacts/proxy.wasm [EVIDENCE_DIR]
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from prack_wire import CONFIG as SINGLE_CONFIG
from prack_wire import CALLER, PROXY, Flow, Wire, branch, headers, one, ready, response

PEERS = (('127.0.0.3', 15070), ('127.0.0.4', 15071))
ROGUE = ('127.0.0.5', 15072)
CONFIG = SINGLE_CONFIG + '''[proxy.group]
alternate = "127.0.0.4:15071"
serial_domain = "serial.invalid"
parallel_domain = "parallel.invalid"
redirect_domain = "redirect.invalid"
'''


class ForkWire(Wire):
    def __init__(self, client, primary, alternate, rogue):
        super().__init__(client, primary, rogue)
        self.peers = (primary, alternate)
        self.sockets = (client, primary, alternate, rogue)

    def drain_evidence(self):
        count = 0
        for sock in self.sockets:
            for _ in range(128):
                sock.setblocking(False)
                try:
                    packet, source = sock.recvfrom(16385)
                except BlockingIOError:
                    break
                assert source == PROXY, 'unexpected endpoint during evidence collection'
                self.record('from-ksip', sock, packet)
                count += 1
            else:
                raise AssertionError('residual packet bound exceeded')
            sock.setblocking(True)
        return count


class GroupFlow(Flow):
    def __init__(self, wire, name, mode='parallel'):
        super().__init__(wire, name)
        self.mode = mode
        self.user = {'single': b'100', 'serial': b'110', 'parallel': b'111', 'redirect': b'112'}[mode]
        self.initial_uri = b'sip:' + self.user + b'@sip.lab.invalid'
        self.initial_to = b'<' + self.initial_uri + b'>'
        self.invite = self.request('INVITE', 1, self.invite_branch, to=self.initial_to,
                                   uri=self.initial_uri, route=False, extra=[b'Supported: 100rel'])
        self.requests = {}
        self.legs = {}
        self.cancels = {}
        self.pracks = []
        self.confirmed = set()
        self.closed = set()
        for index, (ip, port) in enumerate(PEERS):
            self.legs[index] = {'tag': f'peer-{index}-'.encode() + secrets.token_hex(8).encode(),
                                'target': b'sip:' + self.user + f'@{ip}:{port}'.encode()}

    def to(self, index):
        return self.initial_to + b';tag=' + self.legs[index]['tag']

    def start(self):
        self.wire.send(self.wire.client, self.invite)
        self.launch(0)
        self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 100 ')
        if self.mode == 'parallel':
            self.launch(1)

    def launch(self, index):
        assert index not in self.requests, 'fixture attempted duplicate branch launch'
        packet = self.wire.recv(self.wire.peers[index], self.call_id, 'INVITE', 1, b'INVITE ')
        assert one(packet, 'from') == self.from_value
        assert headers(packet, 'via')[1:] == headers(self.invite, 'via')
        assert branch(packet) != self.invite_branch
        assert all(branch(packet) != branch(previous) for previous in self.requests.values()), 'fork branches reused a native Via'
        assert headers(packet, 'supported') == [b'100rel']
        self.requests[index] = packet
        if index == 0:
            self.forwarded = packet
        return packet

    def provisional_packet(self, index, rseq=17, contact=None, body=b''):
        request = self.requests[index]
        target = contact or self.legs[index]['target']
        extra = [b'Require: 100rel', f'RSeq: {rseq}'.encode(), b'Contact: <' + target + b'>']
        extra.extend(b'Record-Route: ' + value for value in headers(request, 'record-route'))
        return response(request, '183 Session Progress', self.legs[index]['tag'], extra, body)

    def provisional(self, index, rseq=17, contact=None, body=b''):
        packet = self.provisional_packet(index, rseq, contact, body)
        self.wire.send(self.wire.peers[index], packet)
        observed = self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 183 ')
        assert one(observed, 'from') == self.from_value and one(observed, 'to') == self.to(index)
        assert one(observed, 'rseq') == str(rseq).encode()
        assert one(observed, 'contact') == b'<' + (contact or self.legs[index]['target']) + b'>'
        route = list(reversed(headers(observed, 'record-route')))
        assert route, 'forwarded reliable provisional omitted proxy route'
        if self.route is None:
            self.route = route
        else:
            assert self.route == route, 'plain fork changed its proxy route set'
        return observed

    def prack(self, index, cseq=2, rseq=17, target=None, to=None):
        return self.request('PRACK', cseq, to=to or self.to(index), uri=target or self.legs[index]['target'],
                            extra=[f'RAck: {rseq} 1 INVITE'.encode()])

    def send_prack(self, index, packet=None, cseq=2, rseq=17, repeats=()):
        packet = packet or self.prack(index, cseq, rseq)
        self.wire.send(self.wire.client, packet)
        forwarded = self.wire.recv(self.wire.peers[index], self.call_id, 'PRACK', cseq, b'PRACK ', repeats=repeats)
        assert forwarded.split(b'\r\n', 1)[0] == b'PRACK ' + self.legs[index]['target'] + b' SIP/2.0'
        for name in ('from', 'to', 'call-id', 'cseq', 'rack', 'contact'):
            assert headers(forwarded, name) == headers(packet, name), f'fork PRACK changed {name}'
        assert one(forwarded, 'rack') == f'{rseq} 1 INVITE'.encode()
        assert headers(forwarded, 'via')[1:] == headers(packet, 'via')
        used = {branch(value) for value in self.requests.values()}
        used.update(branch(value) for _, _, value, _ in self.pracks)
        assert branch(forwarded) != branch(packet) and branch(forwarded) not in used, 'PRACK reused another branch identity'
        self.pracks.append((index, packet, forwarded, cseq))
        return packet, forwarded

    def prack_ok(self, index, forwarded, cseq=2):
        self.wire.send(self.wire.peers[index], response(forwarded, '200 OK', self.legs[index]['tag']))
        final = self.wire.recv(self.wire.client, self.call_id, 'PRACK', cseq, b'SIP/2.0 200 ')
        assert one(final, 'from') == self.from_value and one(final, 'to') == self.to(index), 'crossed PRACK final selected another early dialog'
        return final

    def replay_prack(self, request, cached, cseq=2):
        self.wire.send(self.wire.client, request)
        assert self.wire.recv(self.wire.client, self.call_id, 'PRACK', cseq, b'SIP/2.0 200 ') == cached, 'cached PRACK final crossed sibling identity'
        self.wire.quiet()

    def final_packet(self, index, status='200 OK', extra=()):
        fields = list(extra)
        if status.startswith('200 '):
            fields.append(b'Contact: <' + self.legs[index]['target'] + b'>')
            fields.extend(b'Record-Route: ' + value for value in headers(self.requests[index], 'record-route'))
        return response(self.requests[index], status, self.legs[index]['tag'], fields)

    def accept(self, index):
        self.wire.send(self.wire.peers[index], self.final_packet(index))
        final = self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 200 ')
        assert one(final, 'to') == self.to(index) and one(final, 'contact') == b'<' + self.legs[index]['target'] + b'>'
        self.confirmed.add(index)
        return final

    def branch_ack(self, index, repeats=()):
        ack = self.wire.recv(self.wire.peers[index], self.call_id, 'ACK', 1, b'ACK ', repeats=repeats)
        assert headers(ack, 'via') == headers(self.requests[index], 'via')[:1]
        assert one(ack, 'to') == self.to(index)
        return ack

    def cancel_leg(self, index, repeats=()):
        cancel = self.wire.recv(self.wire.peers[index], self.call_id, 'CANCEL', 1, b'CANCEL ', repeats=repeats)
        assert branch(cancel) == branch(self.requests[index]), 'CANCEL changed authorized INVITE branch'
        self.wire.send(self.wire.peers[index], response(cancel, '200 OK', self.legs[index]['tag']))
        self.cancels[index] = cancel
        return cancel

    def teardown(self, index, cseq=3):
        assert index in self.confirmed
        self.wire.send(self.wire.client, self.request('ACK', 1, to=self.to(index), uri=self.legs[index]['target']))
        ack = self.wire.recv(self.wire.peers[index], self.call_id, 'ACK', 1, b'ACK ')
        assert one(ack, 'to') == self.to(index) and one(ack, 'from') == self.from_value
        self.wire.send(self.wire.client, self.request('BYE', cseq, to=self.to(index), uri=self.legs[index]['target']))
        bye = self.wire.recv(self.wire.peers[index], self.call_id, 'BYE', cseq, b'BYE ')
        assert one(bye, 'to') == self.to(index) and one(bye, 'from') == self.from_value
        self.wire.send(self.wire.peers[index], response(bye, '200 OK', self.legs[index]['tag']))
        final = self.wire.recv(self.wire.client, self.call_id, 'BYE', cseq, b'SIP/2.0 200 ')
        assert one(final, 'to') == self.to(index)
        self.closed.add(index)

    def caller_cancel(self):
        packet = self.request('CANCEL', 1, self.invite_branch, to=self.initial_to, uri=self.initial_uri, route=False)
        self.wire.send(self.wire.client, packet)
        self.wire.recv(self.wire.client, self.call_id, 'CANCEL', 1, b'SIP/2.0 200 ')

    def cancelled_final(self, repeats=None):
        for index in self.requests:
            self.wire.send(self.wire.peers[index], self.final_packet(index, '487 Request Terminated'))
            self.branch_ack(index, (repeats or {}).get(index, ()))
        final = self.wire.recv(self.wire.client, self.call_id, 'INVITE', 1, b'SIP/2.0 487 ')
        self.wire.send(self.wire.client, self.request('ACK', 1, self.invite_branch, to=one(final, 'to'),
                                                     uri=self.initial_uri, route=False))
        return final


def single_with_group(w, name='single-with-group'):
    flow = GroupFlow(w, name, 'single')
    flow.start()
    flow.provisional(0)
    # The alternate is configured, but this request never launched it.
    forged = response(flow.requests[0], '183 Session Progress', flow.legs[1]['tag'],
                      [b'Require: 100rel', b'RSeq: 17', b'Contact: <' + flow.legs[1]['target'] + b'>']
                      + [b'Record-Route: ' + value for value in headers(flow.requests[0], 'record-route')])
    w.silent(name + '-dormant-alternate-response-not-learned', forged, w.peers[1])
    w.silent(name + '-no-prack-to-dormant-alternate', flow.prack(1))
    request, forwarded = flow.send_prack(0)
    cached = flow.prack_ok(0, forwarded)
    flow.replay_prack(request, cached)
    flow.accept(0)
    flow.teardown(0)
    w.quiet()
    w.passed(name + '-configured-alternate-does-not-disable-native-prack')


def parallel_crossed(w):
    flow = GroupFlow(w, 'parallel-crossed')
    flow.start()
    w.send(w.client, flow.invite)
    w.recv(w.client, flow.call_id, 'INVITE', 1, b'SIP/2.0 100 ')
    w.quiet()
    flow.provisional(0)
    flow.provisional(1)
    w.silent('parallel-tag-a-cannot-select-contact-b', flow.prack(0, target=flow.legs[1]['target']))
    w.silent('parallel-tag-b-cannot-select-contact-a', flow.prack(1, target=flow.legs[0]['target']))
    w.silent('parallel-unknown-destination-not-provisioned', flow.prack(0, target=b'sip:111@127.0.0.5:15072'))
    bad_rack = flow.prack(0).replace(b'RAck: 17 1 INVITE', b'RAck: 17 2 INVITE')
    w.silent('parallel-wrong-rack-does-not-consume-either-dialog', bad_rack)
    a_request, a = flow.send_prack(0)
    b_request, b = flow.send_prack(1)
    assert one(a, 'rack') == one(b, 'rack') == b'17 1 INVITE'
    assert one(a, 'cseq') == one(b, 'cseq') == b'2 PRACK'
    w.send(w.client, a_request)
    w.send(w.client, b_request)
    w.quiet(.08)
    assert w.recv(w.peers[0], flow.call_id, 'PRACK', 2, b'PRACK ', timeout=1.2) == a
    assert w.recv(w.peers[1], flow.call_id, 'PRACK', 2, b'PRACK ', timeout=1.2) == b
    w.silent('parallel-crossed-prack-response-source-rejected', response(a, '200 OK', flow.legs[0]['tag']), w.peers[1])
    b_ok = flow.prack_ok(1, b)
    a_ok = flow.prack_ok(0, a)
    flow.replay_prack(a_request, a_ok)
    flow.replay_prack(b_request, b_ok)
    w.passed('parallel-equal-rseq-cseq-crossed-finals-native-retransmit-and-cache')
    flow.accept(0)
    flow.cancel_leg(1)
    w.send(w.peers[1], flow.provisional_packet(1, 18))
    w.quiet()
    w.silent('parallel-winner-does-not-learn-sibling-next-rseq', flow.prack(1, 3, 18))
    # The cancelled sibling's late success is a real second confirmed dialog.
    flow.accept(1)
    flow.teardown(0)
    flow.teardown(1)
    w.silent('parallel-closed-a-does-not-admit-fresh-prack', flow.prack(0, 4))
    w.silent('parallel-closed-b-does-not-admit-fresh-prack', flow.prack(1, 4))
    w.passed('parallel-late-success-both-dialogs-ack-invite-cseq-and-bye')


def branch_transition(w, mode):
    flow = GroupFlow(w, mode + '-actual-transition', mode)
    flow.start()
    flow.provisional(0)
    w.silent(mode + '-dormant-alternate-prack-is-rejected', flow.prack(1))
    if mode == 'serial':
        packet = flow.final_packet(0, '503 Service Unavailable')
    else:
        packet = flow.final_packet(0, '302 Moved Temporarily', [b'Contact: <' + flow.legs[1]['target'] + b'>'])
    w.send(w.peers[0], packet)
    flow.branch_ack(0)
    alternate = flow.launch(1)
    if mode == 'redirect':
        assert alternate.split(b'\r\n', 1)[0] == b'INVITE ' + flow.legs[1]['target'] + b' SIP/2.0', 'redirect did not use authorized Contact'
    flow.provisional(1)
    # The original branch already has a final response, but its previously
    # learned outstanding reliable response still has an independent PRACK.
    a_request, a = flow.send_prack(0)
    b_request, b = flow.send_prack(1)
    b_ok = flow.prack_ok(1, b)
    a_ok = flow.prack_ok(0, a)
    flow.replay_prack(a_request, a_ok)
    flow.replay_prack(b_request, b_ok)
    w.send(w.peers[0], flow.provisional_packet(0, 18))
    w.quiet()
    w.silent(mode + '-terminal-primary-cannot-learn-new-rseq', flow.prack(0, 3, 18))
    flow.accept(1)
    flow.teardown(1)
    w.quiet()
    w.passed(mode + '-actual-authorized-launch-crossed-learned-pracks-and-teardown')


def ambiguous_tag(w, inflight):
    name = 'ambiguous-tag-inflight' if inflight else 'ambiguous-tag-before-prack'
    flow = GroupFlow(w, name)
    flow.start()
    shared = b'ambiguous-' + secrets.token_hex(8).encode()
    flow.legs[0]['tag'] = shared
    flow.legs[1]['tag'] = shared
    flow.provisional(0)
    request, forwarded = flow.send_prack(0) if inflight else (None, None)
    flow.provisional(1)
    assert flow.legs[0]['target'] != flow.legs[1]['target']
    if inflight:
        cached = flow.prack_ok(0, forwarded)
        flow.replay_prack(request, cached)
    w.silent(name + '-first-contact-fresh-admission-sealed', flow.prack(0, 3 if inflight else 2))
    w.silent(name + '-second-contact-fresh-admission-sealed', flow.prack(1))
    flow.caller_cancel()
    flow.cancel_leg(0)
    flow.cancel_leg(1)
    flow.cancelled_final()
    w.quiet()
    w.passed(name + '-duplicate-tag-is-ambiguous-even-with-distinct-contacts')


def sibling_isolation(w):
    flow = GroupFlow(w, 'sibling-isolation')
    flow.start()
    flow.provisional(0)
    flow.provisional(1)
    changed = b'sip:changed@127.0.0.3:15070'
    flow.provisional(0, contact=changed)
    w.silent('one-branch-contact-conflict-seals-that-branch', flow.prack(0))
    request, forwarded = flow.send_prack(1)
    cached = flow.prack_ok(1, forwarded)
    flow.replay_prack(request, cached)
    w.send(w.peers[0], flow.final_packet(0, '486 Busy Here'))
    flow.branch_ack(0)
    flow.accept(1)
    flow.teardown(1)
    w.quiet()
    w.passed('ambiguous-sibling-does-not-destroy-distinct-tag-prack-or-dialog')


def cancel_crossing(w):
    flow = GroupFlow(w, 'parallel-cancel-crossing')
    flow.start()
    flow.provisional(0)
    flow.provisional(1)
    a_request, a = flow.send_prack(0)
    flow.caller_cancel()
    flow.cancel_leg(0, repeats=(a,))
    flow.cancel_leg(1)
    final = flow.cancelled_final({0: (a,)})
    b_request, b = flow.send_prack(1)
    b_ok = flow.prack_ok(1, b)
    a_ok = flow.prack_ok(0, a)
    flow.replay_prack(a_request, a_ok)
    flow.replay_prack(b_request, b_ok)
    w.send(w.peers[1], flow.provisional_packet(1, 18))
    w.quiet()
    w.silent('parallel-cancelled-group-cannot-learn-new-rseq', flow.prack(1, 3, 18))
    w.send(w.client, flow.invite)
    assert w.recv(w.client, flow.call_id, 'INVITE', 1, b'SIP/2.0 487 ') == final, 'crossed PRACK changed cancelled aggregate final'
    w.send(w.client, flow.request('ACK', 1, flow.invite_branch, to=one(final, 'to'), uri=flow.initial_uri, route=False))
    w.quiet()
    w.passed('parallel-learned-pracks-cross-cancel-final-without-fork-revival')


def post_winner_hidden(w):
    flow = GroupFlow(w, 'post-winner-hidden')
    flow.start()
    flow.provisional(0)
    request, forwarded = flow.send_prack(0)
    cached = flow.prack_ok(0, forwarded)
    flow.accept(0)
    # B has emitted no provisional response before the winner. Its first
    # reliable response may release native CANCEL, but cannot provision PRACK.
    w.send(w.peers[1], flow.provisional_packet(1))
    flow.cancel_leg(1, repeats=(flow.requests[1],))
    w.send(w.peers[1], flow.final_packet(1, '487 Request Terminated'))
    flow.branch_ack(1)
    w.quiet()
    w.silent('hidden-post-winner-reliable183-cannot-provision-prack', flow.prack(1))
    flow.replay_prack(request, cached)
    flow.teardown(0)
    w.quiet()
    w.passed('winner-does-not-admit-new-hidden-early-dialog-state')


def summary(w):
    result = []
    all_invite_branches = set()
    all_prack_branches = set()
    for flow in w.flows:
        assert flow.confirmed == flow.closed, 'accepted late-success dialog was not torn down'
        details = []
        for index, endpoint in enumerate(PEERS):
            packets = [item['packet'].encode() for item in w.trace if item['direction'] == 'from-ksip'
                       and tuple(item['endpoint']) == endpoint and headers(item['packet'].encode(), 'call-id') == [flow.call_id]]
            invites = [packet for packet in packets if packet.startswith(b'INVITE ')]
            expected_invites = {branch(flow.requests[index])} if index in flow.requests else set()
            assert {branch(packet) for packet in invites} == expected_invites, 'unlaunched or duplicate logical INVITE branch reached wire'
            assert not (expected_invites & all_invite_branches), 'INVITE branch reused across independent calls'
            all_invite_branches.update(expected_invites)
            pracks = [packet for packet in packets if packet.startswith(b'PRACK ')]
            expected = {branch(packet): packet for owner, _, packet, _ in flow.pracks if owner == index}
            assert {branch(packet) for packet in pracks} == set(expected), 'PRACK leaked to the wrong or unlaunched branch'
            assert all(packet == expected[branch(packet)] for packet in pracks), 'PRACK retransmission changed actual bytes'
            assert not (set(expected) & (all_prack_branches | all_invite_branches)), 'PRACK branch collided with another transaction'
            all_prack_branches.update(expected)
            details.append({'peer': list(endpoint), 'invite_packets': len(invites), 'invite_branches': sorted(value.decode() for value in expected_invites),
                            'prack_packets': len(pracks), 'prack_branches': sorted(value.decode() for value in expected)})
        result.append({'call_id': flow.call_id.decode(), 'mode': flow.mode, 'confirmed_and_closed': sorted(flow.closed), 'branches': details})
    assert not [item for item in w.trace if item['direction'] == 'from-ksip' and tuple(item['endpoint']) == ROGUE], 'traffic escaped to an unauthorized UDP destination'
    assert not (all_invite_branches & all_prack_branches), 'PRACK and INVITE branches collided across calls'
    w.quiet(.3)
    w.passed('actual-wire-branch-counts-prack-isolation-and-no-orphan-traffic')
    return result


def main():
    if not Path('/.dockerenv').is_file() or {item.name for item in Path('/sys/class/net').iterdir()} != {'lo'}:
        raise SystemExit('run inside Linux Docker --network none')
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    binary = str(Path(sys.argv[1]).resolve())
    component = Path(sys.argv[2]).resolve()
    evidence = Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else None
    if evidence:
        evidence.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ksip-prack-fork-') as temporary, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as primary, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as alternate, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rogue:
        for sock, endpoint in ((client, CALLER), (primary, PEERS[0]), (alternate, PEERS[1]), (rogue, ROGUE)):
            sock.bind(endpoint)
        wire = ForkWire(client, primary, alternate, rogue)
        config = Path(temporary) / 'server.toml'
        config.write_text(CONFIG, encoding='utf-8')
        shutil.copyfile(component, config.with_name('router.wasm'))
        log_path = evidence / 'server.log' if evidence else Path(temporary) / 'server.log'
        result, failure = None, None
        with log_path.open('wb') as log, subprocess.Popen([binary, '--config', str(config)], stdout=log,
                                                       stderr=subprocess.STDOUT, env={**os.environ, 'NO_COLOR': '1'}) as server:
            try:
                ready(wire, server)
                single_with_group(wire)
                parallel_crossed(wire)
                branch_transition(wire, 'serial')
                branch_transition(wire, 'redirect')
                ambiguous_tag(wire, False)
                ambiguous_tag(wire, True)
                sibling_isolation(wire)
                cancel_crossing(wire)
                post_winner_hidden(wire)
                single_with_group(wire, 'fresh-single-after-fork-negatives')
                result = summary(wire)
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
                    raise AssertionError('KSIP shutdown exceeded bounded deadline')
                residual = wire.drain_evidence()
                residual_failure = residual > 0 and failure is None
                if residual_failure:
                    failure = f'AssertionError: {residual} orphan datagrams remained after the final quiet gate'
                if evidence:
                    (evidence / 'wire.json').write_text(json.dumps(wire.trace, indent=2) + '\n', encoding='utf-8')
                    (evidence / 'results.json').write_text(json.dumps({'checks': wire.checks, 'flows': result, 'failure': failure,
                                                                      'failures': int(failure is not None or server.returncode != 0),
                                                                      'server_exit_code': server.returncode}, indent=2) + '\n', encoding='utf-8')
                if residual_failure:
                    raise AssertionError(failure)
            assert server.returncode == 0, f'KSIP shutdown exit {server.returncode}; see {log_path}'
        print(f'RESULT checks={len(wire.checks)} flows={len(wire.flows)} failures=0', flush=True)


if __name__ == '__main__':
    main()
