"""Synthetic tests for the sanitized call-suite audit."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

import call_suite_audit as audit


def complete_log():
    lines = ["Browser to browser audio passed."]
    for case in audit.CASES:
        lines.append("E2E START " + case)
        if case in {"push reject", "push accept", "foreground reject", "foreground accept"}:
            if case.startswith("push "):
                lines.append("E2E BACKGROUND Android paused and SIP disconnected before dial")
            lines.extend(["embedded LAB SIP in req 701 INVITE",
                          "embedded LAB SIP out 100 701 INVITE",
                          "embedded LAB SIP out 180 701 INVITE",
                          "embedded LAB SIP out " + ("486" if case.endswith("reject") else "200") + " 701 INVITE",
                          "embedded LAB SIP in req 701 ACK"])
        if case in audit.CALLER_AUDIO:
            lines.append("E2E PASS bidirectional audio and mute caller")
        if case in {"push accept", "foreground accept"}:
            lines.extend(["embedded LAB SIP out req 444 BYE",
                          "embedded LAB SIP in 200 444 BYE"])
        if case == "attended transfer":
            lines.append("E2E PASS bidirectional audio and mute target")
        if case in audit.TRANSFERS:
            lines.extend(["embedded LAB SIP out req 123 REFER",
                          "embedded LAB SIP in 202 123 REFER"])
        lines.append("E2E PASS " + case)
    lines.append("00:42 +6: All tests passed!")
    return "\n".join(lines) + "\n"


class AuditTests(unittest.TestCase):
    def check_log(self, text, expected):
        counts, clean = audit.audit(io.StringIO(text))
        self.assertEqual(clean, expected)
        return counts

    def test_complete_and_diagnostics(self):
        text = complete_log() + "LAB SIP out 403 3 UPDATE\nLAB SIP out 403 4 BYE\n"
        counts = self.check_log(text, True)
        self.assertEqual((counts["cases_passed"], counts["update_403_lines"],
                          counts["bye_403_lines"]), (6, 1, 1))
        self.assertEqual((counts["background_checks"], counts["incoming_sequences"]), (2, 4))

    def test_incoming_order_and_transaction_evidence(self):
        background = "E2E BACKGROUND Android paused and SIP disconnected before dial\n"
        invite = "embedded LAB SIP in req 701 INVITE\n"
        trying = "embedded LAB SIP out 100 701 INVITE\n"
        ringing = "embedded LAB SIP out 180 701 INVITE\n"
        final = "embedded LAB SIP out 200 701 INVITE\n"
        ack = "embedded LAB SIP in req 701 ACK\n"
        bye_response = "embedded LAB SIP in 200 444 BYE\n"
        original = complete_log()

        def modify(case, old, new):
            start = original.index("E2E START " + case + "\n")
            end = original.index("E2E PASS " + case + "\n", start)
            block = original[start:end]
            self.assertIn(old, block)
            return original[:start] + block.replace(old, new, 1) + original[end:]

        for case in ("push reject", "push accept"):
            for replacement in ("", invite + background):
                old = background if not replacement else background + invite
                with self.subTest(case=case, error="background", replacement=replacement):
                    self.check_log(modify(case, old, replacement), False)

        for case in ("push reject", "push accept", "foreground reject", "foreground accept"):
            expected_final = final if case.endswith("accept") else final.replace("200", "486")
            mutations = [
                (ringing, ""),
                (trying + ringing, ringing + trying),
                (ringing, ringing.replace("701", "702")),
                (ack, ack.replace("701", "702")),
                (ack, ""),
                (expected_final, expected_final.replace("200", "486") if case.endswith("accept")
                 else expected_final.replace("486", "200")),
                (expected_final, expected_final + (final.replace("200", "486") if case.endswith("accept") else final)),
            ]
            if case.endswith("accept"):
                mutations += [(bye_response, ""), (bye_response, bye_response.replace("444", "445"))]
            for old, new in mutations:
                with self.subTest(case=case, old=old, new=new):
                    self.check_log(modify(case, old, new), False)

        for case in ("push reject", "push accept", "foreground reject", "foreground accept"):
            for repeated in (invite, ringing):
                with self.subTest(case=case, retransmission=repeated):
                    self.check_log(modify(case, repeated, repeated + repeated), True)

    def test_colored_client_markers(self):
        text = complete_log() + "LAB SIP out 403 8 UPDATE\nLAB SIP out 403 9 BYE\n"
        colored = text.replace("LAB SIP", "\x1b[38;5;244mLAB SIP").replace(" REFER", " REFER\x1b[0m")
        counts = self.check_log(colored, True)
        self.assertEqual((counts["matched_transfers"], counts["audio_mute_checks"]), (2, 5))
        self.assertEqual((counts["update_403_lines"], counts["bye_403_lines"]), (1, 1))
        self.check_log(colored.replace("in 202 123", "in 202 124"), False)
        self.check_log(colored + "Signal\x1b[0mR connection error\n", False)

    def test_failures_and_signalr_are_global(self):
        for failure in ("E2E FAIL x", "E2E MEDIA FAIL x", "Some tests failed",
                        "error and ERROR in SignalR", "SIGNALR error error",
                        "SignalR connection failed 0 times. retrying in 500.0ms..."):
            with self.subTest(failure=failure):
                counts = self.check_log(complete_log() + failure + "\n", False)
                if "signalr" in failure.lower():
                    self.assertEqual(counts["signalr_error_lines"], 1)

    def test_required_order_and_evidence(self):
        original = complete_log()
        variants = [
            original.replace("Browser to browser audio passed.\n", ""),
            original.replace("E2E START push reject\n", ""),
            original.replace("E2E PASS push reject\n", ""),
            original.replace("E2E PASS bidirectional audio and mute caller\n", "", 1),
            original.replace("E2E PASS bidirectional audio and mute target\n", ""),
            original.replace("LAB SIP in 202 123 REFER", "LAB SIP in 202 124 REFER", 1),
            original.replace("00:42 +6: All tests passed!", ""),
            original.replace("E2E START push reject", "E2E START unattended transfer"),
            original.replace("E2E PASS push reject", "All tests passed!\nE2E PASS push reject"),
            original + "x" * (audit.MAX_LINE + 1),
        ]
        for text in variants:
            with self.subTest(text_length=len(text)):
                self.check_log(text, False)

    def test_cli_exit_and_sanitized_output(self):
        script = os.path.join(os.path.dirname(__file__), "call_suite_audit.py")
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "private-identifier.log")
            for payload, expected in ((complete_log(), 0), ("secret SignalR ERROR\n", 2), ("\udcff", 1)):
                with open(path, "wb") as stream:
                    stream.write(payload.encode("utf-8", errors="surrogateescape"))
                result = subprocess.run([sys.executable, "-B", script, path], capture_output=True, text=True)
                self.assertEqual(result.returncode, expected)
                self.assertNotIn("secret", result.stdout + result.stderr)
                self.assertNotIn("private-identifier", result.stdout + result.stderr)
                if expected != 1:
                    self.assertTrue(all(isinstance(value, int) for value in json.loads(result.stdout).values()))
            result = subprocess.run([sys.executable, "-B", script], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
