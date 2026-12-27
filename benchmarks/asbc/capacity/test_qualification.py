import unittest

from qualification import central_rate, qualifies


class OfferTests(unittest.TestCase):
    def setUp(self):
        self.result = dict(calls=6500, rate=100, exit=0, failed=0, unresolved=0,
                           ok=6500, sink=6500, rtt_count=6500)
        self.end = {"SuccessfulCall(C)": "6500", "FailedCall(C)": "0", "OutgoingCall(C)": "6500"}

    def test_long_trial_requires_steady_completions(self):
        self.assertTrue(qualifies(self.result, self.end, self.end, 95))
        for rate in [None, 0, 94.99]:
            self.assertFalse(qualifies(self.result, self.end, self.end, rate))

    def test_short_offer_still_requires_two_endpoints(self):
        result = dict(self.result, rate=1000)
        self.assertTrue(qualifies(result, self.end, self.end, None))
        self.assertFalse(qualifies(result, self.end, None, None))
        for key in ("FailedCall(C)", "SuccessfulCall(C)"):
            partial = {**self.end, key: "1"}
            self.assertFalse(qualifies(result, self.end, partial, None))
            self.assertFalse(qualifies(result, partial, self.end, None))

    def test_missing_setup_sample_and_timeout_fail(self):
        for key, value in (("exit", 255), ("rtt_count", 6499), ("unresolved", 1)):
            self.assertFalse(qualifies({**self.result, key: value}, self.end, self.end, 100))

    def test_rate_excludes_start_and_drain(self):
        rows = [{"CurrentTime": f"date time {t}", "SuccessfulCall(C)": str(n)}
                for t, n in [(0, 0), (1, 50), (3, 235), (4, 380), (5, 500)]]
        self.assertEqual(central_rate(rows), 92.5)
        self.assertIsNone(central_rate(rows[:4]))
        self.assertIsNone(central_rate(list(reversed(rows))))


if __name__ == "__main__":
    unittest.main()
