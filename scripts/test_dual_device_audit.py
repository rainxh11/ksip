"""Public synthetic dual-device traces. No private harness required."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import dual_device_audit as audit


def reg(role):
    return [role + ">REGISTER", role + "<REGISTER200"]


def ring(role):
    return [role + "<INVITE", role + ">INVITE100", role + ">INVITE180"]


def cancelled(role):
    return [role + "<CANCEL", role + ">CANCEL200", role + ">INVITE487", role + "<ACK"]


def scenario(case):
    rows = ["START " + case] + reg("caller") + reg("a")
    wake = int(case not in {"register", "live"})
    if not wake:
        rows += reg("b")
    if case == "register":
        rows += reg("a") + reg("b")
    else:
        rows += ["caller>INVITE", "caller<INVITE100", "caller<INVITE180"]
        if case == "wrong-wake":
            rows += reg("b")
        if case != "cancel-before-wake":
            if wake:
                rows += reg("a")
            rows += ring("a")
        if case.startswith("cancel"):
            rows += ["caller>CANCEL", "caller<CANCEL200", "caller<INVITE487", "caller>ACK"]
            rows += cancelled("a") if case == "cancel" else reg("a")
            rows += reg("b")
        else:
            fork = case in {"late-a", "late-b", "refresh", "live"}
            if fork:
                if wake:
                    rows += reg("b")
                rows += ring("b")
                if case == "refresh":
                    rows += reg("b")
            winner = "b" if case in {"live", "late-b", "refresh"} else "a"
            rows += [winner + ">INVITE200", winner + "<ACK", "caller<INVITE200", "caller>ACK"]
            if fork:
                rows += cancelled("a" if winner == "b" else "b")
            if case == "after-answer":
                rows += reg("b")
            for n in range(1, 4):
                for role in ("caller", winner):
                    rows.append(f"AUDIO {role} {n} 10 300 100")
            rows += ["caller>BYE", winner + "<BYE", winner + ">BYE200", "caller<BYE200"]
    rows += [f"PASS {case} invite/cancel {wake} {wake}"]
    return rows + reg("a") + reg("b") + reg("caller")


class DualDeviceTests(unittest.TestCase):
    def check(self, case, rows, expected=False):
        counts, passed = audit.audit_case(case, io.StringIO("\n".join(rows) + "\n"))
        self.assertIs(passed, expected, counts)
        return counts

    def test_all_scenarios(self):
        for case in audit.CASES:
            with self.subTest(case=case):
                counts = self.check(case, scenario(case), True)
                self.assertEqual(counts["cleanup_successes"], 3)
                self.assertEqual(counts["audio_windows"], 0 if case.startswith("cancel") or case == "register" else 6)

    def test_every_frame_required(self):
        for case in audit.CASES:
            rows = scenario(case)
            for i, item in enumerate(rows):
                with self.subTest(case=case, i=i, item=item):
                    self.check(case, rows[:i] + rows[i+1:])

    def test_duplicate_frame_only_ringing_can_repeat(self):
        rows = scenario("late-b")
        for i, item in enumerate(rows):
            with self.subTest(item=item):
                self.check("late-b", rows[:i] + [item] + rows[i:], item.endswith("INVITE180"))

    def test_late_or_premature_registration(self):
        for case, role, before in [
            ("late-b", "b", "a<INVITE"), ("after-answer", "b", "caller>ACK"),
            ("cancel-before-wake", "a", "caller>CANCEL"), ("cancel", "b", "a<ACK"),
            ("wrong-wake", "b", "a<INVITE"), ("refresh", "b", "b<INVITE")]:
            rows = scenario(case)
            start = rows.index("caller>INVITE")
            i = rows.index(role + ">REGISTER", start)
            if case == "refresh":
                i = rows.index(role + ">REGISTER", i + 1)
            del rows[i:i+2]
            j = rows.index(before)
            rows[j:j] = reg(role)
            with self.subTest(case=case):
                self.check(case, rows)

    def test_unwanted_invite_and_wrong_wake_counts(self):
        for case in ("wrong-wake", "after-answer", "cancel", "cancel-before-wake"):
            rows = scenario(case)
            self.check(case, rows[:-7] + ring("b") + rows[-7:])
            rows[-7] = f"PASS {case} invite/cancel 1 0"
            self.check(case, rows)

    def test_illegal_frames_and_late_errors(self):
        for event in ("a>INVITE180", "b>INVITE487", "b<INVITE", "a>UPDATE", "caller<REGISTER502",
                      "FAILED cleanup a", "FAIL late-a", "PASS", "AUDIO garbage", "b<BYE", "c<INVITE"):
            rows = scenario("late-a")
            self.check("late-a", rows[:-7] + [event] + rows[-7:])
            self.check("late-a", rows + [event])

    def test_misordered_branch_and_media(self):
        for earlier, later in [("b<INVITE", "b>INVITE100"), ("b>INVITE200", "a<CANCEL"),
                               ("a>INVITE487", "a<ACK"), ("a<ACK", "AUDIO caller 1 10 300 100"),
                               ("AUDIO b 1 10 300 100", "AUDIO caller 2 10 300 100"),
                               ("AUDIO b 3 10 300 100", "caller>BYE")]:
            rows = scenario("late-b")
            i, j = rows.index(earlier), rows.index(later)
            rows[i], rows[j] = rows[j], rows[i]
            with self.subTest(earlier=earlier, later=later):
                self.check("late-b", rows)

    def test_each_audio_floor_and_role(self):
        for sample in ("a 2 9 300 100", "a 2 10 299 100", "a 2 10 300 99",
                       "b 2 10 300 100", "a 1 10 300 100"):
            rows = scenario("late-a")
            rows[rows.index("AUDIO a 2 10 300 100")] = "AUDIO " + sample
            self.check("late-a", rows)

    def test_bounded_input(self):
        counts = self.check("live", scenario("live") + ["x" * audit.MAX_LINE])
        self.assertEqual(counts["invalid_input"], 1)
        self.check("live", ["START live"] + ["a>INVITE180"] * (audit.MAX_EVENTS + 1))

    def test_cli_does_not_echo_private_data(self):
        with tempfile.TemporaryDirectory() as folder:
            def run(status):
                result = subprocess.run([sys.executable, "-B", audit.__file__, folder],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stderr, b"")
                self.assertNotIn(b"PRIVATE", result.stdout)
                self.assertEqual(set(json.loads(result.stdout)), set(audit.CASES))

            for case in audit.CASES:
                (Path(folder) / (case + ".log")).write_text("\n".join(scenario(case)), encoding="utf8")
            run(0)
            live = Path(folder) / "live.log"
            live.write_bytes(b"FAIL PRIVATE")
            run(2)
            live.write_bytes(b"PRIVATE\xff")
            run(2)
            live.unlink()
            run(2)
