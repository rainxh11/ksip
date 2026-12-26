import socket
import struct
import tempfile
import unittest
from pathlib import Path

from provisional_gate import CALLER, PEER, PROXY, capture, validate


def message(method, status=None, branch='z9hG4bK-a', call='fixture', number=1, tag='remote'):
    first = f'SIP/2.0 {status} Test' if status else f'{method} sip:test@lab SIP/2.0'
    return (f'{first}\r\nVia: SIP/2.0/UDP proxy;branch={branch}\r\n'
            f'From: <sip:a@lab>;tag=caller\r\nTo: <sip:b@lab>;tag={tag}\r\n'
            f'Call-ID: {call}\r\nCSeq: {number} {method}\r\n'
            'Contact: <sip:b@peer>\r\nContent-Length: 0\r\n\r\n')


def good():
    client = [(1.0, CALLER, PROXY, message('INVITE')),
              (1.1, PROXY, CALLER, message('INVITE', 100)),
              (1.2, CALLER, PROXY, message('CANCEL')),
              (1.3, PROXY, CALLER, message('CANCEL', 200)),
              (1.51, PROXY, CALLER, message('INVITE', 180)),
              (1.7, PROXY, CALLER, message('INVITE', 487)),
              (1.8, CALLER, PROXY, message('ACK'))]
    upstream = [(1.05, PROXY, PEER, message('INVITE', branch='z9hG4bK-b')),
                (1.50, PEER, PROXY, message('INVITE', 180, branch='z9hG4bK-b')),
                (1.52, PROXY, PEER, message('CANCEL', branch='z9hG4bK-b')),
                (1.6, PEER, PROXY, message('CANCEL', 200, branch='z9hG4bK-b')),
                (1.69, PEER, PROXY, message('INVITE', 487, branch='z9hG4bK-b')),
                (1.71, PROXY, PEER, message('ACK', branch='z9hG4bK-b'))]
    return client, upstream


class ProvisionalGateTests(unittest.TestCase):
    def test_capture_timestamps_support_both_endiannesses_and_resolutions(self):
        formats = [(b'\xd4\xc3\xb2\xa1', '<', 250_000),
                   (b'\xa1\xb2\xc3\xd4', '>', 250_000),
                   (b'\x4d\x3c\xb2\xa1', '<', 250_000_000),
                   (b'\xa1\xb2\x3c\x4d', '>', 250_000_000)]
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, 17
        ip[12:16], ip[16:20] = socket.inet_aton(PEER), socket.inet_aton(PROXY)
        frame = bytes(20) + bytes(ip) + bytes(8) + message('INVITE', 180).encode('ascii')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'packet.pcap'
            for magic, order, fraction in formats:
                header = magic + struct.pack(order + 'HHIIII', 2, 4, 0, 0, 65535, 276)
                record = struct.pack(order + 'IIII', 42, fraction, len(frame), len(frame))
                path.write_bytes(header + record + frame)
                packets = list(capture(path))
                self.assertEqual(len(packets), 1)
                self.assertEqual(packets[0][:3], (42.25, PEER, PROXY))
                path.write_bytes(header + record + frame[:-1])
                with self.assertRaises(ValueError):
                    list(capture(path))

    def test_cancel_200_is_not_invite_final(self):
        client, upstream = good()
        self.assertAlmostEqual(validate(client, upstream, 'fixture'), 0.01)

    def test_missing_caller_180_fails(self):
        client, upstream = good()
        del client[4]
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_missing_inbound_180_fails(self):
        client, upstream = good()
        del upstream[1]
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_wrong_cseq_or_branch_fails(self):
        client, upstream = good()
        client[4] = (1.51, PROXY, CALLER, message('INVITE', 180, number=2))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')
        client, upstream = good()
        upstream[1] = (1.50, PEER, PROXY, message('INVITE', 180, branch='z9hG4bK-other'))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_wrong_to_tag_or_contact_fails(self):
        client, upstream = good()
        client[4] = (1.51, PROXY, CALLER, message('INVITE', 180, tag='other'))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')
        client, upstream = good()
        client[4] = (1.51, PROXY, CALLER, client[4][3].replace('sip:b@peer', 'sip:other@peer'))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_wrong_order_and_slow_forwarding_fail(self):
        client, upstream = good()
        client[4] = (1.49, PROXY, CALLER, client[4][3])
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')
        client, upstream = good()
        client[4] = (2.1, PROXY, CALLER, client[4][3])
        client[5] = (2.2, PROXY, CALLER, client[5][3])
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_initial_provisional_after_final_fails(self):
        client, upstream = good()
        client[4] = (1.75, PROXY, CALLER, client[4][3])
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_retransmitted_provisional_after_final_fails(self):
        client, upstream = good()
        client.append((1.9, PROXY, CALLER, message('INVITE', 180)))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_retransmission_before_final_must_be_forwarded(self):
        client, upstream = good()
        upstream.insert(2, (1.53, PEER, PROXY, message('INVITE', 180, branch='z9hG4bK-b')))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')
        client.insert(5, (1.54, PROXY, CALLER, message('INVITE', 180)))
        validate(client, upstream, 'fixture')

    def test_different_provisional_after_final_fails(self):
        client, upstream = good()
        client.append((1.9, PROXY, CALLER, message('INVITE', 183)))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')

    def test_late_upstream_provisional_is_allowed_if_not_forwarded(self):
        client, upstream = good()
        upstream.append((1.9, PEER, PROXY, message('INVITE', 180, branch='z9hG4bK-b')))
        validate(client, upstream, 'fixture')

    def test_after_downstream_final_but_before_caller_final_is_not_forwarded(self):
        client, upstream = good()
        upstream.insert(-1, (1.695, PEER, PROXY, message('INVITE', 180, branch='z9hG4bK-b')))
        validate(client, upstream, 'fixture')
        client.insert(-2, (1.696, PROXY, CALLER, message('INVITE', 180)))
        with self.assertRaises(ValueError):
            validate(client, upstream, 'fixture')


if __name__ == '__main__':
    unittest.main()
