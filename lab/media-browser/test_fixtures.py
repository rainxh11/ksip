"""Fail-closed checks for the synthetic browser lab fixtures."""
import unittest
import bridge
import uas


def sip(method="INVITE", uri="sip:100@sip.lab.invalid", call="one@browser.invalid", seq=1, extra=""):
    media = "Contact: <sip:caller@browser.invalid;transport=ws>\r\nContent-Type: application/sdp\r\n" if method == "INVITE" else ""
    body = "v=0\r\n" if method == "INVITE" else ""
    return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-abc;rport\r\n"
            f"From: <sip:caller@sip.lab.invalid>;tag=a\r\nTo: <sip:100@sip.lab.invalid>\r\n"
            f"Call-ID: {call}\r\nCSeq: {seq} {method}\r\n{media}{extra}Content-Length: {len(body)}\r\n\r\n{body}")


class Transport:
    def __init__(self):
        self.sent = []
    def sendto(self, data, peer):
        self.sent.append((data, peer))


class Writer:
    def __init__(self):
        self.frames = []
    def write(self, value):
        self.frames.append(value)
    def close(self):
        pass


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.gateway = bridge.Datagram()
        self.transport = Transport()
        self.gateway.connection_made(self.transport)

    def test_one_fixed_invite_and_correlated_response(self):
        self.gateway.forward(sip())
        data, target = self.transport.sent[0]
        self.assertEqual(target, bridge.SERVER)
        self.assertIn(b"Via: SIP/2.0/UDP 172.30.97.21:5061;branch=", data)
        self.gateway.writer = Writer()
        via = data.decode().split("\r\n")[1]
        response = ("SIP/2.0 200 OK\r\n" + via + "\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-abc;rport\r\n"
                    "From: <sip:caller@sip.lab.invalid>;tag=a\r\nTo: <sip:100@sip.lab.invalid>;tag=b\r\n"
                    "Call-ID: one@browser.invalid\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n").encode()
        self.gateway.datagram_received(response, ("172.30.97.99", 5060))
        self.assertFalse(self.gateway.writer.frames)
        self.gateway.datagram_received(response.replace(b"1 INVITE", b"2 BYE"), bridge.SERVER)
        self.assertFalse(self.gateway.writer.frames)
        self.gateway.datagram_received(response, bridge.SERVER)
        self.assertEqual(len(self.gateway.writer.frames), 1)
        self.assertNotIn(b"172.30.97.21:5061", self.gateway.writer.frames[0])

    def test_denies_untrusted_targets_credentials_and_second_invite(self):
        for packet in (sip(uri="sip:999@sip.lab.invalid"), sip(method="REGISTER"), sip(extra="Authorization: secret\r\n"), sip(extra="Route: <sip:attacker.invalid;lr>\r\n")):
            with self.assertRaises(ValueError):
                self.gateway.forward(packet)
        self.assertFalse(self.transport.sent)
        self.gateway.forward(sip())
        with self.assertRaises(ValueError):
            self.gateway.forward(sip())
        with self.assertRaises(ValueError):
            self.gateway.forward(sip("BYE", "sip:100@172.30.97.11:5060", seq=2, extra="Route: <sip:attacker.invalid;lr>\r\n"))
        self.assertEqual(len(self.transport.sent), 1)

    def test_allows_only_exact_dialog_target_and_route(self):
        self.gateway.forward(sip())
        route = "Route: <sip:172.30.97.10:5060;lr>\r\n"
        with self.assertRaises(ValueError):
            self.gateway.forward(sip("ACK", "sip:100@172.30.97.11:5060", seq=1, extra=route))
        self.gateway.answered = True
        self.gateway.forward(sip("ACK", "sip:100@172.30.97.11:5060", seq=1, extra=route))
        self.gateway.forward(sip("BYE", "sip:100@172.30.97.11:5060", seq=2, extra=route))
        self.assertEqual(len(self.transport.sent), 3)
        self.assertTrue(all(target == bridge.SERVER for _, target in self.transport.sent))


class DecoderTests(unittest.TestCase):
    def test_pcmu_and_packet_bounds(self):
        self.assertEqual(uas.decode_pcmu(0xff), 0)
        self.assertGreater(uas.decode_pcmu(0x80), 1000)
        self.assertLess(uas.decode_pcmu(0), -1000)
        self.assertIsNone(uas.payload(b"short"))
        packet = bytes((0x80, 0, 0, 1)) + bytes(8) + bytes((0xff, 0x80))
        self.assertEqual(uas.payload(packet), bytes((0xff, 0x80)))
        self.assertIsNone(uas.payload(bytes((0x80, 8)) + bytes(10) + b"x"))


if __name__ == "__main__":
    unittest.main()