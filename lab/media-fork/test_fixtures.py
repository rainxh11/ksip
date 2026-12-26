"""Bounded fixture and failure checks; these are not media acceptance."""
import os
import unittest

os.environ.update(PEER_IP='172.29.98.11', PEER_NAME='a')
import peer
import probe


def reliable_invite():
    return ('INVITE sip:111@parallel.invalid SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 172.29.98.10:5060;branch=z9hG4bK-invite\r\n'
            'Via: SIP/2.0/UDP 172.29.98.20:5061;branch=z9hG4bK-caller\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            'To: <sip:111@sip.lab.invalid>\r\nCall-ID: reliable-test\r\n'
            'CSeq: 1 INVITE\r\nRequire: 100rel\r\n'
            'Record-Route: <sip:172.29.98.10:5060;lr>\r\nContent-Length: 0\r\n\r\n')


def valid_prack():
    return ('PRACK sip:111@172.29.98.11:5060 SIP/2.0\r\n'
            'Via: SIP/2.0/UDP 172.29.98.10:5060;branch=z9hG4bK-prack\r\n'
            'Via: SIP/2.0/UDP 172.29.98.20:5061;branch=z9hG4bK-caller-prack\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            'To: <sip:111@sip.lab.invalid>;tag=fork-a\r\nCall-ID: reliable-test\r\n'
            'CSeq: 2 PRACK\r\nRAck: 17 1 INVITE\r\nContent-Length: 0\r\n\r\n')


class FixtureTests(unittest.TestCase):
    def test_relay_offer_and_denials(self):
        good = 'v=0\r\nc=IN IP4 172.29.98.13\r\nm=audio 30022 RTP/AVP 0\r\n'
        self.assertEqual(peer.relay_port(good), 30022)
        for bad in (good.replace('172.29.98.13', '172.29.98.20'),
                    good.replace('30022', '29998'), good.replace('RTP/AVP 0', 'RTP/AVP 8')):
            with self.assertRaises(ValueError):
                peer.relay_port(bad)

    def test_sdp_answer_requires_relay(self):
        good = 'SIP/2.0 200 OK\r\n\r\nc=IN IP4 172.29.98.13\r\nm=audio 30030 RTP/AVP 0\r\n'
        self.assertEqual(probe.media_port(good), 30030)
        with self.assertRaises(AssertionError):
            probe.media_port(good.replace('172.29.98.13', '172.29.98.11'))

    def test_branch_observer_requires_success_for_exact_branch(self):
        lab = object.__new__(probe.Lab)
        lab.operations = [{'command': 'delete', 'branch': 'a', 'result': 'error'},
                          {'command': 'delete', 'branch': 'b', 'result': 'ok'}]
        self.assertFalse(lab.operation('delete', 'a'))
        self.assertTrue(lab.operation('delete', 'b'))
        self.assertFalse(lab.operation('answer', 'b'))

    def test_dialog_reply_requires_exact_tag_and_invite_cseq(self):
        lab = object.__new__(probe.Lab)
        lab.responses = ['SIP/2.0 200 OK\r\nTo: <sip:b@example.invalid>;tag=fork-b\r\nCSeq: 1 INVITE\r\n\r\n']
        self.assertIsNotNone(lab.dialog_reply('b'))
        self.assertIsNone(lab.dialog_reply('a'))
        lab.responses[0] = lab.responses[0].replace('1 INVITE', '2 BYE')
        self.assertIsNone(lab.dialog_reply('b'))

    def test_response_preserves_all_vias_and_tags(self):
        packet = ('INVITE sip:111@parallel.invalid SIP/2.0\r\nVia: first\r\nVia: second\r\n'
                  'From: <sip:a@example.invalid>;tag=x\r\nTo: <sip:b@example.invalid>\r\n'
                  'Call-ID: test\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n')
        reply = peer.response(packet, 200, 'abc').decode()
        self.assertEqual(peer.fields(reply, 'Via'), ['first', 'second'])
        self.assertIn(';tag=fork-a', peer.field(reply, 'To'))
        self.assertEqual(peer.field(reply, 'Content-Length'), '3')

    def test_early_response_has_dialog_metadata_and_sdp(self):
        packet = ('INVITE sip:111@parallel.invalid SIP/2.0\r\nVia: first\r\n'
                  'From: <sip:a@example.invalid>;tag=x\r\nTo: <sip:b@example.invalid>\r\n'
                  'Call-ID: test\r\nCSeq: 1 INVITE\r\n'
                  'Record-Route: <sip:proxy.invalid;lr>\r\nContent-Length: 0\r\n\r\n')
        reply = peer.response(packet, 183, 'abc').decode()
        self.assertTrue(reply.startswith('SIP/2.0 183 Session Progress\r\n'))
        self.assertEqual(peer.field(reply, 'To'), '<sip:b@example.invalid>;tag=fork-a')
        self.assertEqual(peer.field(reply, 'Record-Route'), '<sip:proxy.invalid;lr>')
        self.assertEqual(peer.field(reply, 'Content-Type'), 'application/sdp')
        self.assertEqual(peer.field(reply, 'Content-Length'), '3')
        lab = object.__new__(probe.Lab)
        lab.responses = [reply]
        self.assertEqual(lab.early_reply('a'), reply)
        self.assertIsNone(lab.early_reply('b'))

    def test_reliable_early_response_preserves_dialog_sdp_and_rseq(self):
        sdp = 'v=0\r\nc=IN IP4 172.29.98.11\r\nm=audio 12000 RTP/AVP 0\r\n'
        progress = peer.ReliableProgress(reliable_invite(), sdp)
        reply = progress.packet.decode()
        self.assertTrue(reply.startswith('SIP/2.0 183 Session Progress\r\n'))
        self.assertEqual(peer.field(reply, 'Require'), '100rel')
        self.assertEqual(peer.field(reply, 'RSeq'), '17')
        self.assertEqual(peer.field(reply, 'To'), '<sip:111@sip.lab.invalid>;tag=fork-a')
        self.assertEqual(peer.field(reply, 'Contact'), '<sip:111@172.29.98.11:5060>')
        self.assertEqual(peer.field(reply, 'Record-Route'), '<sip:172.29.98.10:5060;lr>')
        self.assertEqual(reply.split('\r\n\r\n', 1)[1], sdp)
        self.assertEqual(peer.field(reply, 'Content-Length'), str(len(sdp.encode())))
        self.assertFalse(progress.state['prack_ok'])

    def test_prack_success_is_bodyless_and_duplicate_reply_is_cached(self):
        progress = peer.ReliableProgress(reliable_invite(), 'sdp')
        reply = progress.prack(valid_prack())
        self.assertEqual(reply, progress.prack(valid_prack()))
        text = reply.decode()
        self.assertTrue(text.startswith('SIP/2.0 200 OK\r\n'))
        self.assertEqual(peer.field(text, 'CSeq'), '2 PRACK')
        self.assertEqual(peer.field(text, 'To'), '<sip:111@sip.lab.invalid>;tag=fork-a')
        self.assertEqual(peer.fields(text, 'Via'), peer.fields(valid_prack(), 'Via'))
        self.assertEqual(peer.field(text, 'Content-Length'), '0')
        self.assertEqual(text.split('\r\n\r\n', 1)[1], '')
        self.assertFalse(peer.fields(text, 'Record-Route'))
        self.assertFalse(peer.fields(text, 'Content-Type'))
        self.assertEqual(progress.state['prack_count'], 2)
        self.assertEqual(progress.state['prack_branch'], 'z9hG4bK-prack')

    def test_prack_rejects_wrong_dialog_rack_route_body_and_branch(self):
        good = valid_prack()
        invalid = {
            'other-peer': good.replace('sip:111@172.29.98.11:5060', 'sip:111@172.29.98.12:5060'),
            'call-id': good.replace('reliable-test', 'unrelated-call'),
            'from-tag': good.replace('tag=caller\r\n', 'tag=wrong\r\n'),
            'to-tag': good.replace('tag=fork-a', 'tag=fork-b'),
            'cseq': good.replace('2 PRACK', '3 PRACK'),
            'rseq': good.replace('17 1 INVITE', '18 1 INVITE'),
            'invite-sequence': good.replace('17 1 INVITE', '17 2 INVITE'),
            'method': good.replace('17 1 INVITE', '17 1 UPDATE'),
            'duplicate-rack': good.replace('RAck: 17 1 INVITE', 'RAck: 17 1 INVITE\r\nRAck: 17 1 INVITE'),
            'route-leak': good.replace('Content-Length:', 'Route: <sip:172.29.98.10:5060;lr>\r\nContent-Length:'),
            'body': good.replace('Content-Length: 0\r\n\r\n', 'Content-Length: 1\r\n\r\nx'),
            'undeclared-body': good + 'x',
            'content-type': good.replace('Content-Length:', 'Content-Type: application/sdp\r\nContent-Length:'),
            'transport': good.replace('SIP/2.0/UDP 172.29.98.10', 'SIP/2.0/TCP 172.29.98.10'),
            'reused-invite-branch': good.replace('branch=z9hG4bK-prack\r\n', 'branch=z9hG4bK-invite\r\n'),
            'missing-branch': good.replace(';branch=z9hG4bK-prack\r\n', '\r\n'),
            'duplicate-branch': good.replace(';branch=z9hG4bK-prack\r\n', ';branch=z9hG4bK-prack;branch=z9hG4bK-other\r\n'),
        }
        for reason, packet in invalid.items():
            with self.subTest(reason=reason):
                progress = peer.ReliableProgress(reliable_invite(), 'sdp')
                with self.assertRaises(ValueError):
                    progress.prack(packet)
                self.assertFalse(progress.state['prack_ok'])
                self.assertEqual(progress.state['prack_count'], 0)
                self.assertEqual(progress.state['invalid_pracks'], 1)

    def test_same_cseq_prack_cannot_change_transaction_after_success(self):
        progress = peer.ReliableProgress(reliable_invite(), 'sdp')
        original = progress.prack(valid_prack())
        with self.assertRaises(ValueError):
            progress.prack(valid_prack().replace('branch=z9hG4bK-prack\r\n', 'branch=z9hG4bK-another\r\n'))
        self.assertEqual(progress.reply, original)
        self.assertEqual(progress.state['prack_count'], 1)
        self.assertTrue(progress.state['prack_ok'])

    def test_provisional_replay_keeps_prack_and_final_requires_acceptance(self):
        progress = peer.ReliableProgress(reliable_invite(), 'sdp')
        provisional = progress.packet
        with self.assertRaises(ValueError):
            progress.require_answer()
        progress.prack(valid_prack())
        progress.require_answer()
        self.assertEqual(progress.packet, provisional)
        self.assertTrue(progress.state['prack_ok'])
        self.assertEqual(progress.state['prack_count'], 1)
        with self.assertRaises(ValueError):
            progress.require_answer(terminated=True)
        with self.assertRaises(ValueError):
            progress.prack(valid_prack(), terminated=True)
        self.assertEqual(progress.state['prack_count'], 1)

    def test_reliable_progress_requires_explicit_100rel_and_bounds_packets(self):
        with self.assertRaises(ValueError):
            peer.ReliableProgress(reliable_invite().replace('Require: 100rel', 'Supported: 100rel'), 'sdp')
        progress = peer.ReliableProgress(reliable_invite(), 'sdp')
        progress.state['prack_count'] = 128
        with self.assertRaises(ValueError):
            progress.prack(valid_prack())
        self.assertEqual(progress.state['prack_count'], 128)
        legacy = peer.response(reliable_invite(), 183, 'sdp').decode()
        self.assertFalse(peer.fields(legacy, 'Require'))
        self.assertFalse(peer.fields(legacy, 'RSeq'))


if __name__ == '__main__':
    unittest.main()
