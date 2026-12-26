"""Offline operator checks using disposable files inside Linux Docker."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


AUDIT = Path(__file__).resolve().parents[2] / "scripts" / "push_journal_audit.py"


class JournalAudit(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="private-audit-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "secret-journal"
        self.path.touch(mode=0o600)

    def audit(self, code, *options):
        result = subprocess.run(
            [sys.executable, "-B", AUDIT, *options, self.path],
            capture_output=True, timeout=4, check=False,
        )
        self.assertEqual(result.returncode, code)
        for marker in (b"secret", b"private-audit-", b"a" * 64, b"b" * 64, b"Traceback"):
            self.assertNotIn(marker, result.stdout + result.stderr)
        if code == 1:
            self.assertFalse(result.stdout)
            self.assertTrue(result.stderr)
            return
        self.assertFalse(result.stderr)
        return json.loads(result.stdout)

    def test_pairs_without_exposing_ids_or_changing_content(self):
        a, b, c = ("a" * 64, "b" * 64, "c" * 64)
        content = (f"wake:{a}\ncancel:{a}\ncancel:{b}\nwake:{c}\n"
                   f"reg-secret\nwake:{c.upper()}\ncancel:short\n").encode()
        self.path.write_bytes(content)
        before = self.path.stat()
        self.assertEqual(self.audit(0), dict(
            records=7, remaining=4089, wake=2, cancel=2, paired=1,
            wake_only=1, cancel_only=1, other=3,
        ))
        self.assertEqual(before.st_mtime_ns, self.path.stat().st_mtime_ns)
        self.assertEqual(before.st_ino, self.path.stat().st_ino)
        self.assertEqual(self.path.read_bytes(), content)

    def test_capacity(self):
        for count, code in ((0, 0), (4094, 0), (4095, 2), (4096, 2), (4097, 1)):
            with self.subTest(count=count):
                self.path.write_text("".join(f"secret-{n}\n" for n in range(count)))
                summary = self.audit(code)
                if code != 1:
                    self.assertEqual(summary["remaining"], 4096 - count)
                    self.assertEqual(summary["records"], count)

    def test_configured_capacity_and_full_history_duplicates(self):
        token = "c" * 64
        lines = [f"wake:{token}\n"] + [f"secret-{n}\n" for n in range(4096)]
        lines.append(f"cancel:{token}\n")
        self.path.write_text("".join(lines))
        self.audit(1)
        summary = self.audit(0, "--max-ids", "8192")
        self.assertEqual(summary, dict(
            records=4098, remaining=4094, wake=1, cancel=1, paired=1,
            wake_only=0, cancel_only=0, other=4096,
        ))
        with self.path.open("a") as journal:
            journal.write(lines[0])
        self.audit(1, "--max-ids", "8192")

    def test_crlf_byte_budget_can_bind_before_the_id_count(self):
        for crs, code in ((116, 0), (117, 2)):
            self.path.write_bytes(b"".join(
                f"{i:0128d}".encode() + (b"\r\n" if i < crs else b"\n")
                for i in range(4094)))
            self.assertEqual(self.audit(code)["remaining"], 2)

    def test_invalid_capacity(self):
        for value in ("0", "4095", "1048577", "-1", "1.0", "secret", "9" * 100):
            with self.subTest(value=value):
                self.audit(1, "--max-ids", value)
        self.assertEqual(self.audit(0, "--max-ids", "1048576")["remaining"], 1048576)

    def test_stream_rejects_oversized_line_and_incomplete_tail(self):
        prefix = b"".join(f"secret-{n}\n".encode() for n in range(4096))
        for tail in (b"x" * 129 + b"\n", b"unfinished"):
            with self.subTest(tail_length=len(tail)):
                self.path.write_bytes(prefix + tail)
                self.audit(1, "--max-ids", "8192")

    def test_invalid_or_incomplete(self):
        for content in (b"secret", b"secret\nsecret\n", b"secret\n\n",
                        b"secret/hello\n", b"secret-\xff\n", b"x" * 129 + b"\n",
                        b"x" * (4096 * 129 + 1)):
            self.path.write_bytes(content)
            self.audit(1)
            self.assertEqual(content, self.path.read_bytes())

    def test_lock_refusal_and_release(self):
        with self.path.open("rb") as locked:
            fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.audit(1)
        self.audit(0)

    def test_private_directory_and_file(self):
        self.path.chmod(0o640)
        self.audit(1)
        self.path.chmod(0o600)
        self.root.chmod(0o750)
        self.audit(1)
        self.root.chmod(0o700)
        if os.geteuid() == 0:
            os.chown(self.path, 10001, -1)
            self.audit(1)

    def test_missing_links_and_nonregular_files(self):
        original = self.root / "original"
        self.path.rename(original)
        self.audit(1)
        self.assertFalse(self.path.exists())
        self.path.symlink_to(original)
        self.audit(1)
        self.path.unlink()
        os.link(original, self.path)
        self.audit(1)
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        self.audit(1)


if __name__ == "__main__":
    unittest.main()
