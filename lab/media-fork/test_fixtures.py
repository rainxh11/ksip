"""Bounded fixture and failure checks; these are not media acceptance."""
import os
import unittest

os.environ.update(PEER_IP='172.29.98.11', PEER_NAME='a')
import peer
import probe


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


if __name__ == '__main__':
    unittest.main()
