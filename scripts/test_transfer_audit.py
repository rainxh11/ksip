"""Synthetic signaling tests; no private captures or SIP payload fixtures."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import transfer_audit as audit


def phase(case):
    lines = ["E2E START " + case,
             "LAB SIP in req 700 INVITE",
             "LAB SIP out 100 700 INVITE",
             "LAB SIP out 180 700 INVITE",
             "LAB SIP out 200 700 INVITE",
             "LAB SIP in req 700 ACK",
             "E2E PASS bidirectional audio and mute caller"]
    if case == "attended transfer":
        lines += ["LAB SIP out req 80 INVITE",
                  "LAB SIP in 100 80 INVITE",
                  "LAB SIP in 200 80 INVITE",
                  "LAB SIP out req 80 ACK",
                  "LAB SIP out req 900 INVITE",
                  "LAB SIP in 100 900 INVITE",
                  "LAB SIP in 180 900 INVITE",
                  "LAB SIP in 200 900 INVITE",
                  "LAB SIP out req 900 ACK",
                  "E2E PASS bidirectional audio and mute target"]
    lines += ["LAB SIP out req 83 REFER",
              "LAB SIP in 202 83 REFER",
              "LAB SIP in req 701 NOTIFY",
              "LAB SIP out 200 701 NOTIFY",
              "LAB SIP in req 702 NOTIFY",
              "LAB SIP out 200 702 NOTIFY",
              "LAB SIP out req 17 BYE"]
    if case == "attended transfer":
        lines.append("LAB SIP out req 105 BYE")
    lines.append("LAB SIP in 200 17 BYE")
    if case == "attended transfer":
        lines.append("LAB SIP in 200 105 BYE")
    lines.append("E2E PASS " + case)
    return "\n".join(lines) + "\n"


def complete_log():
    return phase("unattended transfer") + phase("attended transfer")


def mixed_log():
    """Observed attended variant: remote BYE/200 before local BYE/200."""
    attended = phase("attended transfer").replace(
        "LAB SIP out req 17 BYE\nLAB SIP out req 105 BYE\n"
        "LAB SIP in 200 17 BYE\nLAB SIP in 200 105 BYE\n",
        "LAB SIP in req 29 BYE\nLAB SIP out 200 29 BYE\n"
        "LAB SIP out req 17 BYE\nLAB SIP in 200 17 BYE\n")
    return phase("unattended transfer") + attended


class TransferAuditTests(unittest.TestCase):
    def check_log(self, text, expected):
        counts, clean = audit.audit(io.StringIO(text))
        self.assertEqual(clean, expected)
        self.assertTrue(all(type(value) is int for value in counts.values()))
        return counts

    def attended(self, old, new):
        text = phase("attended transfer")
        self.assertIn(old, text)
        return phase("unattended transfer") + text.replace(old, new, 1)

    def test_complete_counts(self):
        counts = self.check_log(complete_log(), True)
        self.assertEqual(counts["transfer_phases_passed"], 2)
        self.assertEqual(counts["incoming_sequences"], 2)
        self.assertEqual(counts["outgoing_invite_sequences"], 2)
        self.assertEqual(counts["audio_mute_checks"], 3)
        self.assertEqual(counts["refer_transactions"], 2)
        self.assertEqual(counts["notify_transactions"], 4)
        self.assertEqual(counts["local_bye_transactions"], 3)
        self.assertEqual(counts["remote_bye_transactions"], 0)

    def test_mixed_remote_then_local_teardown(self):
        text = mixed_log().replace("LAB SIP in 200 900 INVITE",
                                   "LAB SIP in req 77 UPDATE\nLAB SIP out 403 77 UPDATE\n"
                                   "LAB SIP in 200 900 INVITE")
        counts = self.check_log(text, True)
        self.assertEqual(counts["transfer_phases_passed"], 2)
        self.assertEqual(counts["local_bye_transactions"], 2)
        self.assertEqual(counts["remote_bye_transactions"], 1)
        self.assertEqual(counts["crossed_bye_403"], 0)
        self.assertEqual(counts["update_403"], 1)

    def test_mixed_teardown_requires_both_complete_transactions(self):
        text = mixed_log()
        for event in ("LAB SIP in req 29 BYE", "LAB SIP out 200 29 BYE",
                      "LAB SIP out req 17 BYE", "LAB SIP in 200 17 BYE"):
            # Restrict mutations to the attended block; the local number also
            # appears in unattended transfer and conveys no dialog identity.
            attended = text[len(phase("unattended transfer")):]
            with self.subTest(event=event):
                self.check_log(phase("unattended transfer") + attended.replace(event + "\n", "", 1), False)

    def test_mixed_teardown_rejects_mismatches_and_rejected_byes(self):
        text = mixed_log()
        for old, new in (("out 200 29 BYE", "out 200 30 BYE"),
                         ("out 200 29 BYE", "out 403 29 BYE"),
                         ("out 200 29 BYE", "in 200 29 BYE"),
                         ("in req 29 BYE", "out req 29 BYE")):
            with self.subTest(old=old, new=new):
                self.check_log(text.replace(old, new), False)

    def test_mixed_teardown_cannot_be_reordered_or_precede_notify(self):
        text = mixed_log()
        remote = "LAB SIP in req 29 BYE\nLAB SIP out 200 29 BYE\n"
        local = "LAB SIP out req 17 BYE\nLAB SIP in 200 17 BYE\n"
        self.check_log(text.replace(remote + local, local + remote), False)
        self.check_log(text.replace(remote + local,
                                    "LAB SIP in req 29 BYE\nLAB SIP out req 17 BYE\n"
                                    "LAB SIP out 200 29 BYE\nLAB SIP in 200 17 BYE\n"), False)
        without_remote = text.replace(remote, "")
        for marker in ("LAB SIP in req 701 NOTIFY", "LAB SIP out 200 702 NOTIFY"):
            with self.subTest(marker=marker):
                # Only the attended notification is changed.
                prefix = phase("unattended transfer")
                attended = without_remote[len(prefix):].replace(marker, remote + marker, 1)
                self.check_log(prefix + attended, False)

    def test_mixed_teardown_does_not_infer_dialog_identity_from_cseq(self):
        self.check_log(mixed_log().replace("29 BYE", "17 BYE"), True)

    def test_mixed_teardown_retransmissions_and_crossed_403(self):
        text = mixed_log()
        doubled = "\n".join(line + ("\n" + line if "LAB SIP " in line else "")
                             for line in text.splitlines()) + "\n"
        counts = self.check_log(doubled, True)
        self.assertEqual(counts["remote_bye_transactions"], 1)
        self.assertEqual(counts["local_bye_transactions"], 2)
        text = text.replace("E2E PASS attended transfer",
                            "LAB SIP in req 31 BYE\nLAB SIP out 403 31 BYE\n"
                            "E2E PASS attended transfer")
        counts = self.check_log(text, True)
        self.assertEqual(counts["crossed_bye_403"], 1)
        self.assertEqual(counts["remote_bye_transactions"], 1)

    def test_mixed_path_never_accepts_two_remote_byes_or_extra_local_bye(self):
        text = mixed_log()
        local = "LAB SIP out req 17 BYE\nLAB SIP in 200 17 BYE\n"
        for replacement in ("LAB SIP in req 30 BYE\nLAB SIP out 200 30 BYE\n",
                            local + "LAB SIP out req 30 BYE\nLAB SIP in 200 30 BYE\n"):
            attended = text[len(phase("unattended transfer")):].replace(local, replacement)
            self.check_log(phase("unattended transfer") + attended, False)
        # Unattended retains its single completed local BYE requirement.
        unattended = phase("unattended transfer").replace(
            local, "LAB SIP in req 30 BYE\nLAB SIP out 200 30 BYE\n")
        self.check_log(unattended + phase("attended transfer"), False)

    def test_passing_mixed_transfer_still_rejects_later_suite_failure(self):
        text = (mixed_log() + "E2E START push reject\n"
                "E2E FAIL push reject\nSome tests failed\n")
        counts = self.check_log(text, False)
        self.assertEqual(counts["transfer_phases_passed"], 2)
        self.assertEqual(counts["remote_bye_transactions"], 1)
        self.assertEqual(counts["explicit_failures"], 2)

    def test_either_phase_order(self):
        self.check_log(phase("attended transfer") + phase("unattended transfer"), True)

    def test_missing_and_duplicate_phases(self):
        for text in ("", phase("attended transfer"), phase("unattended transfer"),
                     complete_log() + phase("unattended transfer"),
                     complete_log().replace("E2E START attended transfer\n", ""),
                     complete_log().replace("E2E PASS attended transfer\n", ""),
                     complete_log().replace("E2E PASS attended transfer", "E2E PASS unattended transfer")):
            with self.subTest(length=len(text)):
                self.check_log(text, False)

    def test_every_required_event_is_necessary(self):
        for case in audit.TRANSFERS:
            text = phase(case)
            for line in text.splitlines():
                # Multiple NOTIFYs are optional, but each observed one must match.
                with self.subTest(case=case, event=line):
                    changed = text.replace(line + "\n", "", 1)
                    other = phase(next(value for value in audit.TRANSFERS if value != case))
                    self.check_log(changed + other, False)

    def test_setup_cseq_and_status_mismatch(self):
        for old, new in (
            ("out 100 700 INVITE", "out 100 701 INVITE"),
            ("out 180 700 INVITE", "out 180 701 INVITE"),
            ("out 200 700 INVITE", "out 200 701 INVITE"),
            ("in req 700 ACK", "in req 701 ACK"),
            ("out 200 700 INVITE", "out 486 700 INVITE"),
            ("in 200 80 INVITE", "in 200 81 INVITE"),
            ("out req 80 ACK", "out req 81 ACK"),
            ("in 200 900 INVITE", "in 200 901 INVITE"),
            ("out req 900 ACK", "out req 901 ACK"),
            ("in 202 83 REFER", "in 202 84 REFER"),
            ("in 202 83 REFER", "in 403 83 REFER"),
            ("out 200 701 NOTIFY", "out 200 703 NOTIFY"),
            ("out 200 701 NOTIFY", "out 403 701 NOTIFY"),
            ("in 200 105 BYE", "in 200 106 BYE"),
            ("in 200 105 BYE", "in 403 105 BYE"),
        ):
            with self.subTest(old=old, new=new):
                self.check_log(self.attended(old, new), False)

    def test_no_inferred_cseq_progression_for_local_byes(self):
        # BYEs deliberately have unrelated numbers; only their responses match.
        self.check_log(complete_log(), True)

    def test_bye_responses_can_arrive_in_either_order(self):
        self.check_log(self.attended("LAB SIP in 200 17 BYE\nLAB SIP in 200 105 BYE",
                                    "LAB SIP in 200 105 BYE\nLAB SIP in 200 17 BYE"), True)

    def test_one_notification_is_enough(self):
        text = complete_log().replace("LAB SIP in req 702 NOTIFY\nLAB SIP out 200 702 NOTIFY\n", "")
        self.check_log(text, True)

    def test_notify_requests_can_overlap(self):
        self.check_log(self.attended(
            "LAB SIP in req 701 NOTIFY\nLAB SIP out 200 701 NOTIFY\nLAB SIP in req 702 NOTIFY",
            "LAB SIP in req 701 NOTIFY\nLAB SIP in req 702 NOTIFY\nLAB SIP out 200 701 NOTIFY"), True)

    def test_no_notification_evidence_fails(self):
        text = complete_log()
        for line in text.splitlines():
            if "NOTIFY" in line:
                text = text.replace(line + "\n", "")
        self.check_log(text, False)

    def test_ordered_evidence_cannot_be_rearranged(self):
        text = phase("attended transfer")
        # Move each setup event ahead of its immediate prerequisite.
        lines = text.splitlines(keepends=True)
        for index in range(2, lines.index("LAB SIP in 202 83 REFER\n") + 1):
            changed = lines.copy()
            changed[index - 1], changed[index] = changed[index], changed[index - 1]
            with self.subTest(index=index):
                self.check_log(phase("unattended transfer") + "".join(changed), False)

    def test_spurious_transactions_fail(self):
        for extra in ("LAB SIP out req 999 REFER", "LAB SIP in 202 999 REFER",
                      "LAB SIP out req 999 INVITE", "LAB SIP in req 999 ACK",
                      "LAB SIP out req 999 BYE", "LAB SIP in 200 999 BYE",
                      "LAB SIP out 200 999 NOTIFY", "LAB SIP in req 999 CANCEL"):
            with self.subTest(extra=extra):
                self.check_log(self.attended("E2E PASS attended transfer", extra + "\nE2E PASS attended transfer"), False)

    def test_retransmissions_are_preserved_without_extra_success_counts(self):
        text = complete_log()
        original = self.check_log(text, True)
        doubled = "\n".join(line + ("\n" + line if "LAB SIP " in line else "")
                             for line in text.splitlines()) + "\n"
        counts = self.check_log(doubled, True)
        self.assertEqual(counts["retransmissions"], sum("LAB SIP " in line for line in text.splitlines()))
        for key in ("transfer_phases_passed", "notify_transactions", "local_bye_transactions"):
            self.assertEqual(counts[key], original[key])
        # Delayed retransmission from a completed setup transaction is valid.
        self.check_log(self.attended("E2E PASS attended transfer", "LAB SIP out 200 700 INVITE\nE2E PASS attended transfer"), True)

    def test_audio_cannot_be_duplicated_or_moved(self):
        for role in ("caller", "target"):
            marker = "E2E PASS bidirectional audio and mute " + role
            self.check_log(self.attended(marker, marker + "\n" + marker), False)
        self.check_log(self.attended("E2E PASS bidirectional audio and mute target", AUDIO_BAD), False)

    def test_same_cseq_cannot_fake_two_outgoing_invites(self):
        self.check_log(self.attended("900", "80"), False)
        text = phase("attended transfer").replace("900", "80")
        self.check_log(phase("unattended transfer") + text, False)

    def test_observed_update_and_crossed_bye_are_diagnostics(self):
        text = self.attended("LAB SIP in 200 900 INVITE",
                             "LAB SIP in req 77 UPDATE\nLAB SIP out 403 77 UPDATE\nLAB SIP in 200 900 INVITE")
        text = text.replace("LAB SIP in 200 105 BYE", "LAB SIP in req 78 BYE\nLAB SIP out 403 78 BYE\nLAB SIP in 200 105 BYE")
        counts = self.check_log(text, True)
        self.assertEqual((counts["update_403"], counts["crossed_bye_403"]), (1, 1))
        self.assertEqual(counts["local_bye_transactions"], 3)
        for old, new in (("out 403 77 UPDATE", "out 403 79 UPDATE"),
                         ("out 403 78 BYE", "out 403 79 BYE"),
                         ("out 403 78 BYE", "out 200 78 BYE"),
                         ("LAB SIP in 200 105 BYE\n", ""),
                         ("LAB SIP out 403 77 UPDATE\n", "")):
            with self.subTest(old=old):
                self.check_log(text.replace(old, new), False)

    def test_unmatched_or_early_diagnostics_fail(self):
        for extra in ("LAB SIP out 403 12 UPDATE", "LAB SIP out 403 13 BYE",
                      "LAB SIP in req 13 BYE\nLAB SIP out 403 13 BYE",
                      "LAB SIP in req 12 UPDATE\nLAB SIP out 403 12 UPDATE"):
            with self.subTest(extra=extra):
                self.check_log(self.attended("LAB SIP in req 700 INVITE", extra + "\nLAB SIP in req 700 INVITE"), False)

    def test_unrelated_cases_and_colored_embedded_markers(self):
        other = ("E2E START push accept\nLAB SIP in req 9 INVITE\n"
                 "E2E PASS bidirectional audio and mute caller\nE2E PASS push accept\n")
        text = complete_log().replace("LAB SIP ", "embedded \x1b[38;5;244mLAB SIP ")
        text = text.replace(" INVITE\n", " INVITE\x1b[0m\n")
        self.check_log(other + text + other, True)

    def test_combined_markers_preserve_text_order(self):
        text = complete_log().replace("INVITE\nLAB SIP out 100", "INVITE LAB SIP out 100")
        self.check_log(text, True)
        self.check_log(self.attended("LAB SIP in req 700 INVITE\nLAB SIP out 100 700 INVITE",
                                    "LAB SIP out 100 700 INVITE LAB SIP in req 700 INVITE"), False)

    def test_malformed_markers_and_global_failures(self):
        for extra in ("LAB SIP in req 99999999999 INVITE", "LAB SIP in 999 8 INVITE",
                      "LAB SIP in req 8 INVITE-suffix",
                      "LAB SIP in req 8", "E2E FAIL private failure",
                      "E2E MEDIA FAIL private failure", "Some tests failed"):
            with self.subTest(extra=extra):
                self.check_log(self.attended("E2E PASS attended transfer", extra + "\nE2E PASS attended transfer"), False)

    def test_input_and_event_limits(self):
        self.check_log(complete_log() + "x" * (audit.MAX_LINE + 1), False)
        for limit in ("MAX_INPUT", "MAX_LINES", "MAX_EVENTS"):
            with self.subTest(limit=limit), mock.patch.object(audit, limit, 1):
                self.check_log(complete_log(), False)

    def test_cli_safe_json_and_exit_codes(self):
        script = os.path.join(os.path.dirname(__file__), "transfer_audit.py")
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "private-path.log")
            for payload, code in ((complete_log().encode(), 0), (b"private-secret\n", 2), (b"\xff", 2)):
                with open(path, "wb") as stream:
                    stream.write(payload)
                result = subprocess.run([sys.executable, "-B", script, path], capture_output=True, text=True)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("private", result.stdout)
                self.assertTrue(all(type(value) is int for value in json.loads(result.stdout).values()))
            for args in ([], [os.path.join(directory, "private-missing")]):
                result = subprocess.run([sys.executable, "-B", script, *args], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, "")
                self.assertEqual(json.loads(result.stdout), {"invalid_input": 1})


AUDIO_BAD = "E2E PASS bidirectional audio and mute unknown"


if __name__ == "__main__":
    unittest.main()
