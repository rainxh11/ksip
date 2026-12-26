"""Synthetic negative controls for the diagnostic, run only in Linux Docker."""
import contextlib
import io
import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import early_cancel_difference as gate

CALLER, PROXY, PEER = gate.CALLER, gate.PROXY, gate.PEER


def sip(method, status=None, *, call='fixture', branch='z9hG4bK-client',
        sentby='172.29.84.20:5061', uri='sip:100@sip.lab.invalid', number=1,
        tag=None):
    if tag is None:
        tag = 'remote' if status not in (None, 100) or method == 'ACK' else ''
    start = f'SIP/2.0 {status} Test' if status else f'{method} {uri} SIP/2.0'
    return (f'{start}\r\nVia: SIP/2.0/UDP {sentby};branch={branch}\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            f'To: <sip:100@sip.lab.invalid>{";tag=" + tag if tag else ""}\r\n'
            f'Call-ID: {call}\r\nCSeq: {number} {method}\r\n'
            f'Contact: <sip:100@{PEER}:5060>\r\nContent-Length: 0\r\n\r\n')


def fixture(side):
    def client(method, status=None):
        return sip(method, status, call=f'{side}-cancel')
    def peer(method, status=None):
        return sip(method, status, call=f'{side}-cancel', branch='z9hG4bK-peer',
                   sentby=f'{PROXY}:5060', uri='sip:100@asterisk-a.invalid')
    callers = [(1.0, CALLER, PROXY, client('INVITE')),
               (1.1, PROXY, CALLER, client('INVITE', 100)),
               (1.2, CALLER, PROXY, client('CANCEL')),
               (1.3, PROXY, CALLER, client('CANCEL', 200)),
               (1.7, PROXY, CALLER, client('INVITE', 487)),
               (1.8, CALLER, PROXY, client('ACK'))]
    if side == 'ksip':
        callers.insert(4, (1.51, PROXY, CALLER, client('INVITE', 180)))
    upstream = [(1.05, PROXY, PEER, peer('INVITE')),
                (1.15, PROXY, PEER, peer('INVITE')),
                (1.5, PEER, PROXY, peer('INVITE', 180)),
                (1.52, PROXY, PEER, peer('CANCEL')),
                (1.6, PEER, PROXY, peer('CANCEL', 200)),
                (1.69, PEER, PROXY, peer('INVITE', 487)),
                (1.71, PROXY, PEER, peer('ACK'))]
    return {'client': callers, 'upstream': upstream}


def pcap(rows, *, order='<', nano=False, link=276):
    magic = {('<', False): b'\xd4\xc3\xb2\xa1', ('>', False): b'\xa1\xb2\xc3\xd4',
             ('<', True): b'\x4d\x3c\xb2\xa1', ('>', True): b'\xa1\xb2\x3c\x4d'}[(order, nano)]
    result = magic + struct.pack(order + 'HHIIII', 2, 4, 0, 0, 65535, link)
    for timestamp, src, dst, msg in rows:
        payload = msg.encode('ascii')
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, 17
        struct.pack_into('!H', ip, 2, 28 + len(payload))
        ip[12:16], ip[16:20] = socket.inet_aton(src), socket.inet_aton(dst)
        udp = struct.pack('!HHHH', 5061 if src == CALLER else 5060,
                          5061 if dst == CALLER else 5060, 8 + len(payload), 0)
        prefix = {1: bytes(12) + b'\x08\x00', 113: bytes(14) + b'\x08\x00',
                  276: b'\x08\x00' + bytes(18)}[link]
        frame = prefix + ip + udp + payload
        seconds = int(timestamp)
        fraction = round((timestamp - seconds) * (1_000_000_000 if nano else 1_000_000))
        result += struct.pack(order + 'IIII', seconds, fraction, len(frame), len(frame)) + frame
    return result


class EarlyCancelDifferenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.data = {side: fixture(side) for side in gate.SIDES}
        self.write()

    def write(self):
        for side, legs in self.data.items():
            directory = self.root / side
            directory.mkdir(exist_ok=True)
            rows = [{'name': name, 'seconds': 1, 'error': None}
                    for name in ('ready', *gate.SCENARIOS)]
            (directory / 'results.json').write_text(json.dumps(rows), encoding='ascii')
            for leg, packets in legs.items():
                (directory / f'{leg}.pcap').write_bytes(pcap(packets))
            responses = [msg for _, src, _, msg in legs['client'] if src == PROXY]
            (directory / 'cancel-client.log').write_bytes('\n---\n'.join(responses).encode('ascii'))
            for name, expected in gate.EXPECTED.items():
                packets = [sip(method, status, call=f'{side}-{name}') for method, status in expected]
                (directory / f'{name}-client.log').write_bytes('\n---\n'.join(packets).encode('ascii'))

    def fails(self):
        self.write()
        with self.assertRaises((ValueError, UnicodeError)):
            gate.diagnose(self.root)

    def replace(self, side, leg, index, old, new):
        rows = self.data[side][leg]
        t, src, dst, msg = rows[index]
        self.assertIn(old, msg)
        rows[index] = t, src, dst, msg.replace(old, new)

    def test_exact_difference_and_existing_independent_gates(self):
        with patch.object(gate.cancel_gate, 'validate', wraps=gate.cancel_gate.validate) as cancel, \
                patch.object(gate.cancel_gate, 'validate_client_wire',
                             wraps=gate.cancel_gate.validate_client_wire) as caller, \
                patch.object(gate.provisional_gate, 'validate',
                             wraps=gate.provisional_gate.validate) as provisional:
            self.assertAlmostEqual(gate.diagnose(self.root), 0.01)
            self.assertEqual((cancel.call_count, caller.call_count, provisional.call_count), (2, 2, 1))

    def test_cli_reports_diagnosis_and_preserves_strict_failure(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(gate.main([str(self.root)]), 0)
        self.assertIn('Strict comparison remains FAILED', output.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(gate.main([]), 1)
            self.assertEqual(gate.main([str(self.root / 'missing')]), 1)

    def test_each_unaffected_pair_must_match(self):
        for name in gate.EXPECTED:
            with self.subTest(name=name):
                self.write()
                path = self.root / 'ksip' / f'{name}-client.log'
                path.write_text(sip('INVITE', 503), encoding='ascii', newline='')
                with self.assertRaises(ValueError):
                    gate.diagnose(self.root)

    def test_equal_but_wrong_unaffected_pair_fails(self):
        for side in gate.SIDES:
            (self.root / side / 'timeout-client.log').write_text(sip('INVITE', 503),
                                                               encoding='ascii', newline='')
        with self.assertRaises(ValueError):
            gate.diagnose(self.root)

    def test_normalization_matches_original_duplicate_and_100_handling(self):
        packets = [gate.message(sip('INVITE', code)) for code in (100, 180, 180, 487, 487)]
        self.assertEqual(gate.normalized(packets), [('INVITE', 180), ('INVITE', 487)])

    def test_exact_expected_difference_is_required(self):
        for side in gate.SIDES:
            with self.subTest(side=side):
                self.data = {s: fixture(s) for s in gate.SIDES}
                if side == 'kamailio':
                    self.data[side]['client'].insert(4, (1.51, PROXY, CALLER,
                                                        sip('INVITE', 180, call=f'{side}-cancel')))
                else:
                    del self.data[side]['client'][4]
                self.fails()

    def test_missing_caller_or_peer_ack_on_either_side(self):
        for side in gate.SIDES:
            for leg in ('client', 'upstream'):
                with self.subTest(side=side, leg=leg):
                    self.data = {s: fixture(s) for s in gate.SIDES}
                    self.data[side][leg].pop()
                    self.fails()

    def test_missing_or_repeated_inbound_180_on_either_side(self):
        for side in gate.SIDES:
            for repeat in (False, True):
                with self.subTest(side=side, repeat=repeat):
                    self.data = {s: fixture(s) for s in gate.SIDES}
                    rows = self.data[side]['upstream']
                    if repeat:
                        t, src, dst, msg = rows[2]
                        rows.insert(3, (t + 0.001, src, dst, msg))
                    else:
                        del rows[2]
                    self.fails()

    def test_repeated_caller_response_is_not_normalized_away(self):
        self.data['ksip']['client'].insert(5, (1.515, PROXY, CALLER,
                                               self.data['ksip']['client'][4][3]))
        self.fails()

    def test_unexpected_extra_downstream_response(self):
        self.data['kamailio']['upstream'].insert(3, (1.51, PEER, PROXY,
            sip('INVITE', 183, call='kamailio-cancel', branch='z9hG4bK-peer', sentby=f'{PROXY}:5060')))
        self.fails()

    def test_reference_180_must_follow_caller_cancel_200(self):
        t, src, dst, msg = self.data['kamailio']['client'][3]
        self.data['kamailio']['client'][3] = 1.51, src, dst, msg
        self.fails()

    def test_peer_cancel_must_follow_inbound_180(self):
        rows = self.data['kamailio']['upstream']
        rows[2:4] = [(1.49, *rows[3][1:]), (1.5, *rows[2][1:])]
        self.fails()

    def test_changed_identity_cseq_branch_or_sentby(self):
        mutations = [('Call-ID: kamailio-cancel', 'Call-ID: foreign'),
                     ('CSeq: 1 INVITE', 'CSeq: 2 INVITE'),
                     ('z9hG4bK-peer', 'z9hG4bK-other'),
                     (f'UDP {PROXY}:5060', 'UDP foreign.invalid:5060'),
                     ('tag=caller', 'tag=other'),
                     ('sip:100@sip.lab.invalid', 'sip:other@sip.lab.invalid'),
                     ('tag=remote', 'tag=other'),
                     (f'sip:100@{PEER}:5060', 'sip:other@peer.invalid')]
        for old, new in mutations:
            with self.subTest(old=old):
                self.data = {s: fixture(s) for s in gate.SIDES}
                self.replace('kamailio', 'upstream', 2, old, new)
                self.fails()

    def test_wrong_ack_tag_or_uri(self):
        for side in gate.SIDES:
            for leg in ('client', 'upstream'):
                for old, new in [('tag=remote', 'tag=wrong'), ('ACK sip:100@', 'ACK sip:other@')]:
                    with self.subTest(side=side, leg=leg, old=old):
                        self.data = {s: fixture(s) for s in gate.SIDES}
                        self.replace(side, leg, -1, old, new)
                        self.fails()

    def test_changed_invite_retransmission(self):
        self.replace('kamailio', 'upstream', 1, 'Contact: ', 'X-Different: ')
        self.fails()

    def test_ksip_forwarded_180_identity_and_delay(self):
        for old, new in [('tag=remote', 'tag=wrong'),
                         (f'sip:100@{PEER}:5060', 'sip:other@peer.invalid')]:
            with self.subTest(old=old):
                self.data = {s: fixture(s) for s in gate.SIDES}
                self.replace('ksip', 'client', 4, old, new)
                self.fails()
        self.data = {s: fixture(s) for s in gate.SIDES}
        rows = self.data['ksip']['client']
        rows[4:] = [(2.1, *rows[4][1:]), (2.2, *rows[5][1:]), (2.3, *rows[6][1:])]
        self.fails()

    def test_response_log_must_match_capture_exactly(self):
        path = self.root / 'kamailio' / 'cancel-client.log'
        path.write_bytes(path.read_bytes().replace(b'200 Test', b'200 Other'))
        with self.assertRaises(ValueError):
            gate.diagnose(self.root)

    def test_failed_missing_duplicate_or_extra_probe_result(self):
        path = self.root / 'kamailio' / 'results.json'
        original = json.loads(path.read_text())
        for rows in ([{**row, 'error': 'failed'} if row['name'] == 'ready' else row for row in original],
                     original[:-1], original + [original[0]],
                     [original[0], original[0], *original[2:]],
                     [{**row, 'seconds': float('nan')} for row in original]):
            with self.subTest(rows=rows):
                path.write_text(json.dumps(rows), encoding='ascii')
                with self.assertRaises(ValueError):
                    gate.diagnose(self.root)

    def test_duplicate_json_fields_fail(self):
        (self.root / 'kamailio' / 'results.json').write_text(
            '[{"name":"ready","name":"cancel","seconds":1,"error":null}]', encoding='ascii')
        with self.assertRaises(ValueError):
            gate.diagnose(self.root)

    def test_malformed_or_duplicate_sip_fields_fail(self):
        original = sip('INVITE', 487)
        for malformed in (original.replace('Content-Length: 0', 'Content-Length: 1'),
                          original.replace('Call-ID: fixture', 'Call-ID: fixture\r\nCall-ID: other'),
                          original.replace('CSeq: 1 INVITE', 'CSeq: bad INVITE'),
                          original.replace('487 Test', '999 Test'),
                          original.replace(';branch=', ';branch=one;branch='),
                          original.replace('From:', ' From:'), original + 'extra'):
            with self.subTest(malformed=malformed):
                with self.assertRaises(ValueError):
                    gate.message(malformed)

    def test_pcap_byte_order_resolution_and_link_formats(self):
        path = self.root / 'packet.pcap'
        for order in ('<', '>'):
            for nano in (False, True):
                for link in (1, 113, 276):
                    with self.subTest(order=order, nano=nano, link=link):
                        path.write_bytes(pcap(self.data['ksip']['client'], order=order, nano=nano, link=link))
                        rows = gate.capture(path)
                        self.assertEqual(len(rows), 7)
                        self.assertAlmostEqual(rows[4][0], 1.51)

    def test_malformed_pcap_is_not_silently_ignored(self):
        path = self.root / 'packet.pcap'
        original = pcap(self.data['ksip']['client'])
        mutations = [b'', original[:23], original[:-1], original + b'bad']
        for offset, payload in ((0, b'bad!'), (20, struct.pack('<I', 999)),
                                (28, struct.pack('<I', 1_000_000)),
                                (36, struct.pack('<I', 1)), (40, b'\x86\xdd'),
                                (60, b'\x65'), (62, b'\x00\x01'),
                                (66, b'\x20\x00'), (69, b'\x06'),
                                (84, b'\x00\x01')):
            mutations.append(original[:offset] + payload + original[offset + len(payload):])
        for malformed in mutations:
            with self.subTest(size=len(malformed)):
                path.write_bytes(malformed)
                with self.assertRaises(ValueError):
                    gate.capture(path)

    def test_out_of_order_capture_and_local_time_bounds_fail(self):
        rows = self.data['kamailio']['upstream']
        rows[2] = 0.9, *rows[2][1:]
        self.fails()
        self.data = {s: fixture(s) for s in gate.SIDES}
        rows = self.data['kamailio']['client']
        rows[-1] = 20.0, *rows[-1][1:]
        self.fails()

    def test_input_size_and_packet_count_bounds(self):
        with patch.object(gate, 'MAX_LOG', 8):
            with self.assertRaises(ValueError):
                gate.diagnose(self.root)
        with patch.object(gate, 'MAX_FILE', 24):
            with self.assertRaises(ValueError):
                gate.capture(self.root / 'ksip' / 'client.pcap')
        with patch.object(gate, 'MAX_PACKETS', 2):
            with self.assertRaises(ValueError):
                gate.capture(self.root / 'ksip' / 'client.pcap')


if __name__ == '__main__':
    unittest.main()
