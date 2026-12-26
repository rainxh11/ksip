"""Fixture checks only; these do not prove live relay behavior."""
import os
import unittest
os.environ.update(PEER_IP='172.29.97.11', PEER_NAME='a')
import peer
import probe

class FixtureTests(unittest.TestCase):
    def test_relay_validation(self):
        sdp = 'v=0\r\nc=IN IP4 172.29.97.13\r\nm=audio 30022 RTP/AVP 0\r\n'
        self.assertEqual(peer.relay_port(sdp), 30022)
        for bad in (sdp.replace('172.29.97.13', '172.29.97.11'),
                    sdp.replace('30022', '29999'), sdp.replace('RTP/AVP 0', 'RTP/AVP 8')):
            with self.assertRaises(ValueError):
                peer.relay_port(bad)
        self.assertEqual(probe.media_port('SIP/2.0 200 OK\r\n\r\n' + sdp), 30022)

    def test_bodyless_invite_and_ack_serialization(self):
        call = ('late-test@lab.invalid', 'caller')
        invite = probe.request('INVITE', call, 'z9hG4bK-test', '<sip:b@example.invalid>', 'sip:b@example.invalid')
        self.assertTrue(invite.endswith(b'Content-Length: 0\r\n\r\n'))
        ack = probe.request('ACK', call, 'z9hG4bK-ack', '<sip:b@example.invalid>;tag=a', 'sip:b@example.invalid', body='abc')
        self.assertTrue(ack.endswith(b'Content-Length: 3\r\n\r\nabc'))
        reply = peer.response(invite.decode(), 200, 'abc').decode()
        self.assertIn(';tag=fork-a', peer.field(reply, 'To'))
        self.assertEqual(peer.field(reply, 'Content-Length'), '3')

if __name__ == '__main__':
    unittest.main()
