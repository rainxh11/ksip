import unittest
from cancel_gate import PEER, PROXY, validate, validate_client_wire


def message(method, status=None, call='call-a', branch='z9hG4bK-test', number=1):
    start = f'SIP/2.0 {status} Test' if status else f'{method} sip:test@lab SIP/2.0'
    return (f'{start}\r\nVia: SIP/2.0/UDP 172.29.84.10;branch={branch}\r\n'
            f'Call-ID: {call}\r\nCSeq: {number} {method}\r\nContent-Length: 0\r\n\r\n')


def good():
    client = [message('INVITE', 100), message('CANCEL', 200), message('INVITE', 180), message('INVITE', 487)]
    downstream = [(PROXY, PEER, message('INVITE')), (PEER, PROXY, message('INVITE', 180)),
                  (PROXY, PEER, message('CANCEL')), (PEER, PROXY, message('CANCEL', 200)),
                  (PEER, PROXY, message('INVITE', 487)), (PROXY, PEER, message('ACK'))]
    return client, downstream


class CancelGateTests(unittest.TestCase):
    def test_valid_distinct_transactions_and_optional_provisional(self):
        client, packets = good()
        validate(client, packets)
        validate([p for p in client if '180 Test' not in p], packets)
        validate([client[0], client[3], client[1]], packets)

    def test_missing_ack(self):
        client, packets = good()
        with self.assertRaises(ValueError): validate(client, packets[:-1])

    def test_ack_before_final(self):
        client, packets = good()
        packets[-2:] = reversed(packets[-2:])
        with self.assertRaises(ValueError): validate(client, packets)

    def test_cancel_before_provisional(self):
        client, packets = good()
        packets[1:3] = reversed(packets[1:3])
        with self.assertRaises(ValueError): validate(client, packets)

    def test_branch_mismatch(self):
        client, packets = good()
        packets[2] = (PROXY, PEER, message('CANCEL', branch='z9hG4bK-other'))
        with self.assertRaises(ValueError): validate(client, packets)

    def test_client_bad_final_or_identity(self):
        client, packets = good()
        with self.assertRaises(ValueError): validate(client[:-1], packets)
        client[-1] = message('INVITE', 487, call='other')
        with self.assertRaises(ValueError): validate(client, packets)

    def test_unexpected_downstream_response(self):
        client, packets = good()
        packets.insert(3, (PEER, PROXY, message('INVITE', 200)))
        with self.assertRaises(ValueError): validate(client, packets)

    def test_wrong_downstream_cseq(self):
        client, packets = good()
        packets[3] = (PEER, PROXY, message('CANCEL', 200, number=2))
        with self.assertRaises(ValueError): validate(client, packets)

    def test_provisional_after_final(self):
        client, packets = good()
        client[-2:] = reversed(client[-2:])
        with self.assertRaises(ValueError): validate(client, packets)
        client, packets = good()
        client.append(message('INVITE', 180))
        with self.assertRaises(ValueError): validate(client, packets)

    def test_caller_capture_requires_cancel_and_ack_after_final(self):
        client, _ = good()
        caller = '172.29.84.20'
        wire = [(caller, PROXY, message('INVITE')), (PROXY, caller, message('INVITE', 100)),
                (caller, PROXY, message('CANCEL')), (PROXY, caller, message('CANCEL', 200)),
                (PROXY, caller, message('INVITE', 180)), (PROXY, caller, message('INVITE', 487)),
                (caller, PROXY, message('ACK'))]
        validate_client_wire(client, wire)
        with self.assertRaises(ValueError): validate_client_wire(client, wire[:-1])
        wire[-2:] = reversed(wire[-2:])
        with self.assertRaises(ValueError): validate_client_wire(client, wire)

if __name__ == '__main__': unittest.main()
