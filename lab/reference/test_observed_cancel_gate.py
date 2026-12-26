import unittest

from observed_cancel_gate import EXPECTED, caller_inputs, semantics, validate
from provisional_gate import CALLER, PEER, PROXY


def message(method, status=None, via_branch='z9hG4bK-caller', to=None):
    first = f'SIP/2.0 {status} Test' if status else f'{method} sip:100@sip.lab.invalid SIP/2.0'
    if to is None:
        to = '<sip:100@sip.lab.invalid>' + (';tag=remote' if status or method == 'ACK' else '')
    return (f'{first}\r\nVia: SIP/2.0/UDP proxy;branch={via_branch}\r\n'
            'From: <sip:caller@sip.lab.invalid>;tag=caller\r\n'
            f'To: {to}\r\nCall-ID: observed\r\nCSeq: 1 {method}\r\n'
            'Contact: <sip:100@peer>\r\nContent-Length: 0\r\n\r\n')


def good():
    responses = [message('INVITE', 100), message('INVITE', 180),
                 message('CANCEL', 200), message('INVITE', 487)]
    client = [(1.0, CALLER, PROXY, message('INVITE')),
              (1.01, PROXY, CALLER, responses[0]),
              (1.21, PROXY, CALLER, responses[1]),
              (1.3, CALLER, PROXY, message('CANCEL')),
              (1.31, PROXY, CALLER, responses[2]),
              (1.5, PROXY, CALLER, responses[3]),
              (1.6, CALLER, PROXY, message('ACK'))]
    downstream = [(1.05, PROXY, PEER, message('INVITE', via_branch='z9hG4bK-peer')),
                  (1.2, PEER, PROXY, message('INVITE', 180, 'z9hG4bK-peer')),
                  (1.32, PROXY, PEER, message('CANCEL', via_branch='z9hG4bK-peer')),
                  (1.33, PEER, PROXY, message('CANCEL', 200, 'z9hG4bK-peer')),
                  (1.49, PEER, PROXY, message('INVITE', 487, 'z9hG4bK-peer')),
                  (1.51, PROXY, PEER, message('ACK', via_branch='z9hG4bK-peer'))]
    return client, downstream, responses


class ObservedCancelGateTests(unittest.TestCase):
    def test_cross_system_inputs_normalize_only_call_id_and_branch(self):
        client, _, _ = good()
        changed_ids = [(t, src, dst, msg.replace('Call-ID: observed', 'Call-ID: different')
                        .replace('z9hG4bK-caller', 'z9hG4bK-new')) for t, src, dst, msg in client]
        self.assertEqual(caller_inputs(client, 'observed'), caller_inputs(changed_ids, 'different'))
        changed_ids[0] = (*changed_ids[0][:3], changed_ids[0][3].replace('sip:100@', 'sip:other@'))
        self.assertNotEqual(caller_inputs(client, 'observed'), caller_inputs(changed_ids, 'different'))

    def test_real_crossing_precedes_cancel(self):
        self.assertAlmostEqual(validate(*good()), 0.01)

    def test_missing_forwarded_or_incoming_ring(self):
        for leg, index in ((0, 2), (1, 1)):
            values = good()
            del values[leg][index]
            with self.assertRaises(ValueError):
                validate(*values)

    def test_early_cancel_cannot_substitute_for_observed_case(self):
        client, downstream, responses = good()
        client[3] = (1.1, *client[3][1:])
        with self.assertRaises(ValueError):
            validate(client, downstream, responses)

    def test_caller_ring_cannot_precede_peer_ring(self):
        client, downstream, responses = good()
        client[2] = (1.19, *client[2][1:])
        with self.assertRaises(ValueError):
            validate(client, downstream, responses)

    def test_slow_forwarding_fails(self):
        client, downstream, responses = good()
        downstream[1] = (0.7, *downstream[1][1:])
        with self.assertRaises(ValueError):
            validate(client, downstream, responses)

    def test_caller_identity_or_cseq_mismatch(self):
        for before, after in (('z9hG4bK-caller', 'z9hG4bK-foreign'), ('CSeq: 1', 'CSeq: 2')):
            client, downstream, responses = good()
            client[3] = (*client[3][:3], client[3][3].replace(before, after))
            with self.assertRaises(ValueError):
                validate(client, downstream, responses)

    def test_downstream_branch_mismatch(self):
        client, downstream, responses = good()
        downstream[2] = (*downstream[2][:3], downstream[2][3].replace('z9hG4bK-peer', 'other'))
        with self.assertRaises(ValueError):
            validate(client, downstream, responses)

    def test_180_preserves_tag_contact_and_body(self):
        for before, after in (('tag=remote', 'tag=other'), ('sip:100@peer', 'sip:other@peer'),
                              ('Content-Length: 0\r\n\r\n', 'Content-Length: 1\r\n\r\nx')):
            client, downstream, responses = good()
            client[2] = (*client[2][:3], client[2][3].replace(before, after))
            with self.assertRaises(ValueError):
                validate(client, downstream, responses)

    def test_cancel_retains_original_to_and_uri(self):
        for before, after in (('To: <sip:100@sip.lab.invalid>', 'To: <sip:100@sip.lab.invalid>;tag=remote'),
                              ('CANCEL sip:100@', 'CANCEL sip:other@')):
            client, downstream, responses = good()
            client[3] = (*client[3][:3], client[3][3].replace(before, after))
            with self.assertRaises(ValueError):
                validate(client, downstream, responses)

    def test_both_acks_required(self):
        for leg in (0, 1):
            values = good()
            values[leg].pop()
            with self.assertRaises(ValueError):
                validate(*values)

    def test_extra_provisional_after_final_fails(self):
        client, downstream, responses = good()
        client.append((1.7, PROXY, CALLER, message('INVITE', 180)))
        with self.assertRaises(ValueError):
            validate(client, downstream, responses)

    def test_strict_response_order_and_missing_180_fail(self):
        client, downstream, responses = good()
        self.assertEqual(semantics(responses), EXPECTED)
        for wrong in (responses[:1] + responses[2:],
                      [responses[0], responses[2], responses[1], responses[3]]):
            with self.assertRaises(ValueError):
                validate(client, downstream, wrong)

    def test_log_and_wire_must_agree(self):
        client, downstream, responses = good()
        client[4:6] = reversed(client[4:6])
        with self.assertRaises(ValueError):
            validate(client, downstream, responses)


if __name__ == '__main__':
    unittest.main()
