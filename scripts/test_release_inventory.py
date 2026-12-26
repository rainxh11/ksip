"""Synthetic offline release inventory tests; run in the KSIP Linux container."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import release_inventory as inventory


APK = b"P:musl\nV:1.2.5-r1\nL:MIT\n\nP:alpine-baselayout\nV:3.6.0-r0\nL:GPL-2.0-only\n\n"
LOCK = b'''version = 4
[[package]]
name = "ksip"
version = "0.1.0"
[[package]]
name = "example"
version = "1.2.3"
source = "registry+https://secret:password@example.invalid/index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
'''


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.write("ksip", b"binary")
        self.apk = self.write("installed", APK)
        self.lock = self.write("Cargo.lock", LOCK)
        self.wasm = self.write("router.wasm", b"wasm")
        self.manifest = self.root / "inventory.json"
        self.args = ["--binary", str(self.binary), "--apk-db", str(self.apk),
                     "--cargo-lock", str(self.lock), "--image-id", "sha256:" + "b" * 64,
                     "--revision", "c" * 40, "--component", "router=" + str(self.wasm),
                     "--manifest", str(self.manifest)]

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def run_mode(self, mode, args=None):
        with contextlib.redirect_stderr(io.StringIO()):
            return inventory.main([mode] + (self.args if args is None else args))

    def test_deterministic_inventory_and_verification(self):
        self.assertEqual(self.run_mode("generate"), 0)
        original = self.manifest.read_bytes()
        self.assertEqual(self.run_mode("generate"), 0)
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertEqual(self.run_mode("verify"), 0)
        manifest = json.loads(original)
        self.assertEqual((manifest["bomFormat"], manifest["specVersion"]), ("CycloneDX", "1.6"))
        self.assertEqual([p["name"] for p in manifest["components"]], ["alpine-baselayout", "musl"])
        self.assertEqual(manifest["components"][1]["licenses"][0]["license"]["name"], "MIT")
        props = {p["name"]: p["value"] for p in manifest["metadata"]["properties"]}
        self.assertEqual(props["ksip:runtime-binary-sha256"], inventory.digest(b"binary"))
        self.assertEqual(props["ksip:alpine-installed-db-sha256"], inventory.digest(APK))
        self.assertEqual(props["ksip:cargo-lock-sha256"], inventory.digest(LOCK))
        self.assertEqual(json.loads(props["ksip:declared-wasm-components"])[0]["sha256"], inventory.digest(b"wasm"))
        self.assertIn("not a linked dependency", props["ksip:locked-inputs-scope"])
        self.assertEqual(json.loads(props["ksip:locked-inputs"])[0]["checksum_sha256"], "a" * 64)
        self.assertNotIn(str(self.root).encode(), original)
        self.assertNotIn(b"password", original)

    def test_each_input_and_manifest_tampering_fails(self):
        self.assertEqual(self.run_mode("generate"), 0)
        for path in (self.binary, self.apk, self.lock, self.wasm):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assertNotEqual(self.run_mode("verify"), 0)
                path.write_bytes(original)
        original = self.manifest.read_bytes()
        self.manifest.write_bytes(original.replace(b"musl", b"musk"))
        self.assertNotEqual(self.run_mode("verify"), 0)
        self.manifest.write_text('{"version":1,"version":1}', encoding="utf-8")
        self.assertNotEqual(self.run_mode("verify"), 0)

    def test_invalid_inputs(self):
        for content in (b"", b"P:musl\nV:1\n", b"P:musl\nP:other\nV:1\nL:MIT\n", APK + APK):
            with self.subTest(apk=content):
                self.apk.write_bytes(content)
                self.assertNotEqual(self.run_mode("generate"), 0)
        self.apk.write_bytes(APK)
        for content in (b"not toml", b"version = 4\n", LOCK.replace(b"a" * 64, b"bad"),
                        LOCK.replace(b'checksum = "' + b'a' * 64 + b'"', b'')):
            with self.subTest(lock=content):
                self.lock.write_bytes(content)
                self.assertNotEqual(self.run_mode("generate"), 0)
        self.lock.write_bytes(LOCK)
        for option, value in (("--image-id", "sha256:bad"), ("--revision", "../secret"),
                              ("--component", "../router=" + str(self.wasm))):
            args = self.args.copy()
            args[args.index(option) + 1] = value
            self.assertNotEqual(self.run_mode("generate", args), 0)
        self.assertNotEqual(self.run_mode("generate", self.args + ["--component", "router=" + str(self.wasm)]), 0)

    def test_manifest_cannot_alias_binary_or_change_version_type(self):
        self.manifest.hardlink_to(self.binary)
        self.assertNotEqual(self.run_mode("generate"), 0)
        self.assertEqual(self.binary.read_bytes(), b"binary")
        self.manifest.unlink()
        self.assertEqual(self.run_mode("generate"), 0)
        existing = json.loads(self.manifest.read_bytes())
        existing["version"] = True
        self.manifest.write_text(json.dumps(existing))
        self.assertNotEqual(self.run_mode("verify"), 0)

    def test_cannot_overwrite_input_and_missing_input_is_private(self):
        args = self.args.copy()
        args[args.index("--manifest") + 1] = str(self.binary)
        self.assertNotEqual(self.run_mode("generate", args), 0)
        self.assertEqual(self.binary.read_bytes(), b"binary")
        self.binary.unlink()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertNotEqual(inventory.main(["generate"] + self.args), 0)
        self.assertNotIn(str(self.root), stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
