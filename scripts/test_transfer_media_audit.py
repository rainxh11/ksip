"""Synthetic tests for the supplemental transfer media evidence gate."""

import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import transfer_media_audit as audit
from test_transfer_audit import phase


ARM = "E2E ARM TRANSFER"
MEDIA = "E2E TRANSFER MEDIA "
CASES = ("unattended transfer", "attended transfer")


def payload(case):
    return {
        "callerNoPacketGrowthMs": 0,
        "targetNoPacketGrowthMs": 45000,
        "callerSamples": 2,
        "targetSamples": 300,
        "postBridgeWindows": 3,
        "targetAtArm": int(case == "attended transfer"),
        "maxSampleMs": 750,
        "callerWindows": [[10, 300, 100] for _ in range(3)],
        "targetWindows": [[10, 300, 100] for _ in range(3)],
    }


def media_line(case, data=None):
    return MEDIA + json.dumps(payload(case) if data is None else data, separators=(",", ":"))


def media_phase(case):
    return phase(case).replace("LAB SIP out req 83 REFER", ARM + "\nLAB SIP out req 83 REFER", 1).replace(
        "E2E PASS " + case, media_line(case) + "\nE2E PASS " + case, 1)


def complete_log():
    return "".join(media_phase(case) for case in CASES)


class TransferMediaAuditTests(unittest.TestCase):
    def check_log(self, text, expected):
        counts, clean = audit.audit(io.StringIO(text))
        self.assertIs(clean, expected)
        self.assertIsInstance(counts, dict)

    def changed_payload(self, case, data):
        return complete_log().replace(media_line(case), media_line(case, data), 1)

    def test_valid_both_cases_and_boundary_values(self):
        self.check_log(complete_log(), True)
        text = complete_log()
        for case in CASES:
            data = payload(case)
            data.update(callerNoPacketGrowthMs=45000, targetNoPacketGrowthMs=0,
                        callerSamples=300, targetSamples=2, maxSampleMs=1)
            text = text.replace(media_line(case), media_line(case, data), 1)
        self.check_log(text, True)

    def test_both_phases_and_single_markers_are_required(self):
        for case in CASES:
            self.check_log(media_phase(case), False)
            for marker in (ARM, media_line(case)):
                with self.subTest(case=case, marker=marker[:20]):
                    text = complete_log()
                    # Restrict removal and duplication to the chosen phase.
                    changed = media_phase(case).replace(marker + "\n", "", 1)
                    self.check_log(text.replace(media_phase(case), changed, 1), False)
                    changed = media_phase(case).replace(marker, marker + "\n" + marker, 1)
                    self.check_log(text.replace(media_phase(case), changed, 1), False)

    def test_markers_must_be_in_order_and_inside_phase(self):
        for case in CASES:
            original = media_phase(case)
            media = media_line(case)
            variants = (
                original.replace(ARM + "\n", "", 1).replace("LAB SIP in 202 83 REFER", ARM + "\nLAB SIP in 202 83 REFER", 1),
                original.replace(media + "\n", "", 1).replace("LAB SIP out req 17 BYE", media + "\nLAB SIP out req 17 BYE", 1),
                ARM + "\n" + original.replace(ARM + "\n", "", 1),
                original.replace(media + "\n", "", 1) + media + "\n",
            )
            for changed in variants:
                with self.subTest(case=case, changed=changed):
                    self.check_log(complete_log().replace(original, changed, 1), False)
        self.check_log(ARM + "\n" + complete_log(), False)
        self.check_log(complete_log() + media_line(CASES[0]) + "\n", False)

    def test_wrong_role_and_missing_signaling_or_audio(self):
        for case in CASES:
            data = payload(case)
            data["targetAtArm"] = 1 - data["targetAtArm"]
            self.check_log(self.changed_payload(case, data), False)
            original = media_phase(case)
            required = ["E2E PASS bidirectional audio and mute caller", "LAB SIP out req 83 REFER",
                        "LAB SIP in 202 83 REFER", "LAB SIP in req 701 NOTIFY",
                        "LAB SIP out 200 701 NOTIFY", "LAB SIP out req 17 BYE",
                        "LAB SIP in 200 17 BYE"]
            if case == "attended transfer":
                required += ["E2E PASS bidirectional audio and mute target", "LAB SIP out req 900 INVITE",
                             "LAB SIP in 200 105 BYE"]
            for event in required:
                with self.subTest(case=case, event=event):
                    changed = original.replace(event + "\n", "", 1)
                    self.check_log(complete_log().replace(original, changed, 1), False)

    def test_early_arm_before_audio_and_embedded_markers_fail(self):
        original = complete_log()
        early = original.replace(ARM + "\n", "", 1)
        self.check_log(early.replace("E2E PASS bidirectional", ARM + "\nE2E PASS bidirectional", 1), False)
        self.check_log(original.replace(ARM, "prefix " + ARM, 1), False)
        self.check_log(original.replace(MEDIA, "prefix " + MEDIA, 1), False)

    def test_private_input_never_appears_in_command_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "private-log")
            script = Path(audit.__file__)
            for data, expected in ((None, 2), (b"\xff", 2), (b"private-content", 2),
                                   (b"private-content\n" + complete_log().encode(), 0)):
                if data is not None:
                    path.write_bytes(data)
                result = subprocess.run([sys.executable, "-B", str(script), str(path)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, expected)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("private", result.stdout)
                self.assertTrue(all(type(v) is int for v in json.loads(result.stdout).values()))

    def test_exact_shape_and_numeric_bounds(self):
        for case in CASES:
            base = payload(case)
            variants = []
            for key in base:
                data = copy.deepcopy(base)
                del data[key]
                variants.append(data)
            data = copy.deepcopy(base)
            data["extra"] = 0
            variants.append(data)
            for key, values in {
                "callerNoPacketGrowthMs": [-1, 45001], "targetNoPacketGrowthMs": [-1, 45001],
                "callerSamples": [1, 301], "targetSamples": [1, 301],
                "postBridgeWindows": [2, 4], "targetAtArm": [-1, 2], "maxSampleMs": [0, 751],
            }.items():
                for value in values:
                    data = copy.deepcopy(base)
                    data[key] = value
                    variants.append(data)
            for key in ("callerWindows", "targetWindows"):
                for value in ([], [[10, 300, 100]] * 2, [[10, 300, 100]] * 4,
                              [[10, 300, 100], [10, 300, 100], [10, 300]],
                              [[10, 300, 100], [10, 300, 100], [10, 300, 100, 1]],
                              [[9, 300, 100]] * 3, [[10, 299, 100]] * 3, [[10, 300, 99]] * 3):
                    data = copy.deepcopy(base)
                    data[key] = value
                    variants.append(data)
            for data in variants:
                with self.subTest(case=case, data=data):
                    self.check_log(self.changed_payload(case, data), False)

    def test_wrong_types_nonfinite_malformed_duplicate_keys_and_oversized(self):
        case = CASES[0]
        base = payload(case)
        for key in base:
            for value in (True, None, "1", 1.0, float("nan"), float("inf"), -float("inf")):
                data = copy.deepcopy(base)
                data[key] = value
                with self.subTest(key=key, value=value):
                    self.check_log(self.changed_payload(case, data), False)
        for key in ("callerWindows", "targetWindows"):
            for value in (True, None, "10", 10.0, float("nan"), float("inf")):
                data = copy.deepcopy(base)
                data[key][0][0] = value
                with self.subTest(key=key, value=value):
                    self.check_log(self.changed_payload(case, data), False)
        valid = media_line(case)
        for replacement in (MEDIA + "{", MEDIA + "[]", MEDIA + "null", valid + " trailing",
                            valid.replace('{', '{"callerSamples":2,', 1),
                            MEDIA + '{"padding":"' + "x" * 100000 + '"}'):
            with self.subTest(replacement=replacement[:80]):
                self.check_log(complete_log().replace(valid, replacement, 1), False)


if __name__ == "__main__":
    unittest.main()
