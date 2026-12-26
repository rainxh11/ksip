"""Deterministic SIPp trace checks for the low-rate baseline."""
import runpy
import unittest
from pathlib import Path

latency = runpy.run_path(str(Path(__file__).with_name("load-probe.py")))["latency"]


def message(call, millis, reply=False, batch=1):
    direction = "received" if reply else "sent"
    start = "SIP/2.0 200 OK" if reply else "INVITE sip:100@lab SIP/2.0"
    return (f"-------------------- 2026-12-26 18:00:00.{millis:03d}000\n"
            f"UDP message {direction} (120 bytes):\n\n{start}\n"
            f"Call-ID: load-{batch}-{call}@lab\nCSeq: 1 INVITE\n\n")


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.trace = ''.join(message(i, 100) + message(i, 100 + i, True)
                             for i in range(1, 61))

    def test_first_message_in_each_direction_and_nearest_rank(self):
        actual = latency(self.trace + message(60, 159) + message(60, 190, True), '1')
        self.assertEqual(actual, {'p50': 30, 'p95': 57, 'p99': 60})

    def test_missing_pair_or_incomplete_batch(self):
        for truncated in (self.trace.replace(message(60, 160, True), ''),
                          self.trace.replace(message(60, 100), ''),
                          self.trace.replace('load-1-60@', 'load-1-59@'),
                          self.trace.replace('CSeq: 1 INVITE', 'CSeq: 2 BYE')):
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                latency(truncated, '1')

    def test_foreign_batch(self):
        with self.assertRaisesRegex(ValueError, 'batch identifier'):
            latency(self.trace + message(61, 101, batch=2), '1')

    def test_negative_interval(self):
        with self.assertRaisesRegex(ValueError, 'clock'):
            latency(self.trace.replace(message(60, 160, True), message(60, 99, True)), '1')


if __name__ == '__main__':
    unittest.main()
